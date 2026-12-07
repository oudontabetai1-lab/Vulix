"""Independent Authorization Engine & Differential BOLA/BFLA/BOPLA Verifier.

Pure-Python, zero-network domain service providing a single typed evaluation
contract for access-control verification across Normal, Agent, Hybrid, and
manual differential workflows.

Design invariants:
1. Operations are keyed by a stable composite key and are NEVER filtered out
   by privileged-looking URL regexes (e.g. ``admin``) or deduplicated by
   URL-only seen sets.
2. Token expiry, auth failure, unmet workflow preconditions, soft-404 / SPA
   shell / login-page 200 responses, ambiguous 4xx/5xx statuses (400/404/409/429),
   or unknown denial reasons are NEVER recorded as ``DENIED_CONFIRMED`` and
   NEVER promoted to vulnerable verdicts.
3. Vulnerability confirmation requires HTTP 2xx, a valid authorized
   control/baseline observation, and concrete structured resource evidence
   (exact object ID match, owner marker, sensitive schema field diff, GraphQL
   field data, or confirmed state delta) — never HTTP status, 3xx redirects,
   raw substring containment, or content-length similarity.
4. Write/mutating operations require explicit opt-in via ``WriteSafetyPolicy``
   (``allow_write=True``, dedicated test-data marker, cleanup contract, and
   an atomically consumable thread-safe ``request_budget``).
5. All serialized outputs — including ``composite_key``, ``operation_key``,
   ``request_url``, ``reason``, ``evidence``, and ``diagnostics`` — redact
   credential headers, URL userinfo/query/fragment values, and caller-declared
   secrets/PII without mutating caller inputs.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
from difflib import SequenceMatcher
from enum import Enum
import json
import math
import re
import secrets as _secrets
import threading
from typing import Any, Iterable, Mapping, Optional, Sequence
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit, urlunsplit


# ---------------------------------------------------------------------------
# Exceptions & Constants
# ---------------------------------------------------------------------------


class AuthorizationEngineValidationError(ValueError):
    """Raised when inputs, policies, or observations fail strict validation."""


_MAX_INT64: int = (1 << 63) - 1
_MIN_INT64: int = -(1 << 63)
_MAX_NESTING_DEPTH: int = 32
# 資源上限（超過は入力エラー、または redact_text では丸ごと伏せる）
_MAX_URL_LENGTH: int = 8192
_MAX_URL_DECODE_ROUNDS: int = 4
_MAX_REDACT_INPUT_LENGTH: int = 65536
_MAX_GRAPHQL_LENGTH: int = 100_000
_MAX_GRAPHQL_TOKENS: int = 20_000
# dedup 用の非可逆識別子の鍵。プロセス内でのみ安定（run 内の重複抑止用）。
_DEDUP_HMAC_KEY: bytes = _secrets.token_bytes(32)
REDACTED: str = "[REDACTED]"

VALID_OPERATION_SOURCES: frozenset[str] = frozenset({
    "crawl",
    "har",
    "openapi",
    "graphql",
    "forced_browsing",
    "manual",
})

READ_ONLY_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_PREFIXED_ID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]{0,15}[-_])([0-9]+|[0-9a-fA-F-]{8,})$")
_NUMERIC_SEGMENT_RE = re.compile(r"^\d+$")

_LOGIN_OR_SHELL_RE = re.compile(
    r"(<input[^>]+type=[\"']?password[\"']?"
    r"|log\s*in|sign\s*in|please\s+authenticate|authentication\s+required"
    r"|session\s+expired|id=[\"'](?:root|app|__next)[\"']"
    r"|window\.__INITIAL_STATE__|__NEXT_DATA__|enable\s+javascript\s+to\s+run)",
    re.IGNORECASE,
)

_SOFT_404_RE = re.compile(
    r"(page\s+not\s+found|404\s+not\s+found|resource\s+not\s+found"
    r"|no\s+such\s+(?:resource|record|object|item)|does\s+not\s+exist"
    r"|見つかりません|存在しません)",
    re.IGNORECASE,
)

_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-auth-token",
    "x-access-token",
})

_HEADER_LINE_REDACT_RE = re.compile(
    r"(?im)^([ \t]*(?:authorization|proxy-authorization|set-cookie|cookie|"
    r"x-api-key|x-csrf-token|x-xsrf-token|x-auth-token|x-access-token)[ \t]*:[ \t]*)([^\r\n]+)"
)
_INLINE_HEADER_REDACT_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|set-cookie|cookie|"
    r"x-api-key|x-csrf-token|x-xsrf-token)[ \t]*:[ \t]*([^\r\n]+)"
)
_URL_REDACT_RE = re.compile(r"(https?://[^\s\"'<>]+)", re.IGNORECASE)

_GQL_OP_DEF_RE = re.compile(
    r"\b(query|mutation|subscription)\b(?:\s+([A-Za-z_][A-Za-z0-9_]*))?",
    re.IGNORECASE,
)
_GQL_FIRST_FIELD_RE = re.compile(r"\{\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*:\s*)?([A-Za-z_][A-Za-z0-9_]*)")

_VERDICT_TO_PRIVESC_CHECK: dict[str, tuple[str, str, str, float]] = {
    "VULNERABLE_BOLA": (
        "privesc_horizontal",
        "high",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        6.5,
    ),
    "VULNERABLE_BFLA": (
        "privesc_vertical",
        "high",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        8.1,
    ),
    "VULNERABLE_BOPLA": (
        "mass_assignment",
        "high",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        8.1,
    ),
    "VULNERABLE_UNAUTH": (
        "privesc_unauth",
        "critical",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        9.1,
    ),
    "VULNERABLE_FORCED_BROWSING": (
        "privesc_unauth",
        "high",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        7.5,
    ),
}


# ---------------------------------------------------------------------------
# Enums (Independent Observation Axes & Verdicts)
# ---------------------------------------------------------------------------


class ExpectedDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    UNKNOWN = "UNKNOWN"


class ActorRelationship(str, Enum):
    OWNER = "owner"
    SAME_ROLE_OTHER = "same_role_other"
    LOWER_ROLE = "lower_role"
    HIGHER_ROLE = "higher_role"
    CROSS_TENANT = "cross_tenant"
    UNAUTH = "unauth"


class AuthState(str, Enum):
    AUTHENTICATED = "AUTHENTICATED"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    AUTH_FAILED = "AUTH_FAILED"
    EXPIRED = "EXPIRED"
    UNKNOWN = "UNKNOWN"


class TokenValidity(str, Enum):
    VALID = "VALID"
    EXPIRED = "EXPIRED"
    MISSING = "MISSING"
    UNKNOWN = "UNKNOWN"


class PreconditionState(str, Enum):
    MET = "MET"
    UNMET = "UNMET"
    UNKNOWN = "UNKNOWN"


class ReachabilityState(str, Enum):
    REACHABLE = "REACHABLE"
    SOFT_404_OR_SHELL = "SOFT_404_OR_SHELL"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"


class ExecutionOutcome(str, Enum):
    ALLOWED = "ALLOWED"
    DENIED = "DENIED"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"


class AuthorizationVerdict(str, Enum):
    VULNERABLE_BOLA = "VULNERABLE_BOLA"
    VULNERABLE_BFLA = "VULNERABLE_BFLA"
    VULNERABLE_BOPLA = "VULNERABLE_BOPLA"
    VULNERABLE_UNAUTH = "VULNERABLE_UNAUTH"
    VULNERABLE_FORCED_BROWSING = "VULNERABLE_FORCED_BROWSING"
    DENIED_CONFIRMED = "DENIED_CONFIRMED"
    INCONCLUSIVE_TOKEN_EXPIRED = "INCONCLUSIVE_TOKEN_EXPIRED"
    INCONCLUSIVE_PRECONDITION_UNMET = "INCONCLUSIVE_PRECONDITION_UNMET"
    INCONCLUSIVE_AUTH_FAILED = "INCONCLUSIVE_AUTH_FAILED"
    INCONCLUSIVE_SOFT_404_OR_SHELL = "INCONCLUSIVE_SOFT_404_OR_SHELL"
    INCONCLUSIVE_UNKNOWN_REASON = "INCONCLUSIVE_UNKNOWN_REASON"
    OUT_OF_POLICY_EVIDENCE = "OUT_OF_POLICY_EVIDENCE"


VULNERABLE_VERDICTS: frozenset[AuthorizationVerdict] = frozenset({
    AuthorizationVerdict.VULNERABLE_BOLA,
    AuthorizationVerdict.VULNERABLE_BFLA,
    AuthorizationVerdict.VULNERABLE_BOPLA,
    AuthorizationVerdict.VULNERABLE_UNAUTH,
    AuthorizationVerdict.VULNERABLE_FORCED_BROWSING,
})

INCONCLUSIVE_VERDICTS: frozenset[AuthorizationVerdict] = frozenset({
    AuthorizationVerdict.INCONCLUSIVE_TOKEN_EXPIRED,
    AuthorizationVerdict.INCONCLUSIVE_PRECONDITION_UNMET,
    AuthorizationVerdict.INCONCLUSIVE_AUTH_FAILED,
    AuthorizationVerdict.INCONCLUSIVE_SOFT_404_OR_SHELL,
    AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
    AuthorizationVerdict.OUT_OF_POLICY_EVIDENCE,
})


# ---------------------------------------------------------------------------
# Strict Validation Helpers
# ---------------------------------------------------------------------------


def _validate_str(value: Any, name: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise AuthorizationEngineValidationError(
            f"{name} must be str, got {type(value).__name__}"
        )
    if not allow_empty and not value.strip():
        raise AuthorizationEngineValidationError(f"{name} must be a non-empty string")
    return value


def _validate_optional_str(value: Any, name: str) -> Optional[str]:
    if value is None:
        return None
    return _validate_str(value, name, allow_empty=True)


def _validate_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise AuthorizationEngineValidationError(
            f"{name} must be bool, got {type(value).__name__}"
        )
    return value


def _validate_int(
    value: Any,
    name: str,
    *,
    min_value: int = _MIN_INT64,
    max_value: int = _MAX_INT64,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AuthorizationEngineValidationError(
            f"{name} must be int (not bool), got {type(value).__name__}"
        )
    if value < min_value or value > max_value:
        raise AuthorizationEngineValidationError(
            f"{name} must be between {min_value} and {max_value}"
        )
    return value


def _validate_enum(value: Any, enum_cls: type[Enum], name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    raise AuthorizationEngineValidationError(
        f"{name} must be {enum_cls.__name__}, got {type(value).__name__}"
    )


def _validate_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AuthorizationEngineValidationError(
            f"{name} must be a mapping, got {type(value).__name__}"
        )
    return value


def _validate_str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise AuthorizationEngineValidationError(
            f"{name} must be an iterable of str, got {type(value).__name__}"
        )
    out: list[str] = []
    for idx, item in enumerate(value):
        out.append(_validate_str(item, f"{name}[{idx}]"))
    return tuple(out)


def _validate_json_value(
    value: Any,
    name: str,
    *,
    _seen: Optional[set[int]] = None,
    _depth: int = 0,
) -> Any:
    """Validate JSON-like structures for cycles, depth, NaN/Inf, and >63-bit ints."""
    if _depth > _MAX_NESTING_DEPTH:
        raise AuthorizationEngineValidationError(
            f"{name} exceeds maximum nesting depth ({_MAX_NESTING_DEPTH})"
        )
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if value < _MIN_INT64 or value > _MAX_INT64:
            raise AuthorizationEngineValidationError(
                f"{name} integer exceeds 63-bit signed range"
            )
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise AuthorizationEngineValidationError(f"{name} contains non-finite float")
        return value

    if _seen is None:
        _seen = set()

    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in _seen:
            raise AuthorizationEngineValidationError(f"{name} contains a circular reference")
        _seen.add(obj_id)
        try:
            validated: dict[str, Any] = {}
            for i, (k, v) in enumerate(value.items()):
                if not isinstance(k, str):
                    raise AuthorizationEngineValidationError(
                        f"{name} mapping keys must be str, got {type(k).__name__}"
                    )
                validated[k] = _validate_json_value(
                    v, f"{name}{{#{i}}}", _seen=_seen, _depth=_depth + 1
                )
            return validated
        finally:
            _seen.discard(obj_id)

    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in _seen:
            raise AuthorizationEngineValidationError(f"{name} contains a circular reference")
        _seen.add(obj_id)
        try:
            return [
                _validate_json_value(v, f"{name}[{i}]", _seen=_seen, _depth=_depth + 1)
                for i, v in enumerate(value)
            ]
        finally:
            _seen.discard(obj_id)

    raise AuthorizationEngineValidationError(
        f"{name} contains unsupported type {type(value).__name__}"
    )


def _validate_headers(headers: Any, name: str = "headers") -> dict[str, str]:
    mapping = _validate_mapping(headers, name)
    out: dict[str, str] = {}
    for i, (k, v) in enumerate(mapping.items()):
        ks = _validate_str(k, f"{name} key", allow_empty=False)
        vs = _validate_str(v, f"{name}{{#{i}}}")
        out[ks] = vs
    return out


# ---------------------------------------------------------------------------
# Redaction Helpers
# ---------------------------------------------------------------------------


def _redact_url(url: str) -> str:
    """Redact userinfo and query parameters in a URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    netloc = parts.netloc
    if "@" in netloc:
        _, host = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{host}"
    query = REDACTED if parts.query else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _extract_carrier_secrets(
    headers: Mapping[str, str],
    url: str = "",
) -> list[str]:
    """Extract secret values from credential headers and URL userinfo/query."""
    found: list[str] = []
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADER_NAMES and v:
            found.append(v)
            # Also extract raw token after Bearer/Basic or cookie key=val
            for part in v.split(";"):
                part = part.strip()
                if "=" in part:
                    _, val = part.split("=", 1)
                    if val.strip():
                        found.append(val.strip())
            tokens = v.split()
            if len(tokens) == 2 and tokens[0].lower() in ("bearer", "basic"):
                found.append(tokens[1])
    if url:
        try:
            parts = urlsplit(url)
        except ValueError:
            parts = None
        if parts is not None:
            # Keep wire spellings as well as values echoed after URL/form decoding.
            # fragment は全体と `k=v` の値の両方を候補にする（implicit flow の token 等）。
            tokens = [parts.username, parts.password, parts.fragment]
            for section in (parts.query, parts.fragment):
                tokens.extend(pair.partition("=")[2] for pair in section.split("&"))
            for token in tokens:
                if not token:
                    continue
                found.append(token)
                for decode in (unquote, unquote_plus):
                    found.extend(_bounded_decode_stages(token, decode))
    return found


def _bounded_decode_stages(token: str, decode: Any) -> list[str]:
    """多重デコードの各段階を返す。上限を超えて更にデコードできる値は入力エラー。"""
    stages: list[str] = []
    value = token
    for _ in range(_MAX_URL_DECODE_ROUNDS):
        decoded = decode(value)
        if decoded == value:
            return stages
        stages.append(decoded)
        value = decoded
    if decode(value) != value:
        raise AuthorizationEngineValidationError("URL value exceeds maximum decode depth")
    return stages


def _validate_url(value: Any, name: str, *, allow_empty: bool = True) -> str:
    url = _validate_str(value, name, allow_empty=allow_empty)
    if len(url) > _MAX_URL_LENGTH:
        raise AuthorizationEngineValidationError(f"{name} exceeds maximum length ({_MAX_URL_LENGTH})")
    # 秘匿候補の抽出が上限内で終わることを構築時に確かめる（評価時に例外にしない）。
    _extract_carrier_secrets({}, url)
    return url


def redact_text(text: str, *, known_secrets: Sequence[str] = ()) -> str:
    """Redact credential headers, URL userinfo/query, and known secrets."""
    if not text:
        return text
    if len(text) > _MAX_REDACT_INPUT_LENGTH:
        return REDACTED
    result = _HEADER_LINE_REDACT_RE.sub(r"\1" + REDACTED, text)
    result = _INLINE_HEADER_REDACT_RE.sub(r"\1: " + REDACTED, result)
    result = _URL_REDACT_RE.sub(lambda m: _redact_url(m.group(1)), result)
    for secret in sorted({s for s in known_secrets if s}, key=len, reverse=True):
        result = result.replace(secret, REDACTED)
    return result


def redact_structure(
    value: Any,
    *,
    known_secrets: Sequence[str] = (),
    _seen: Optional[set[int]] = None,
    _depth: int = 0,
) -> Any:
    """Recursively redact secrets/PII/headers in a copy of ``value``."""
    if _depth > _MAX_NESTING_DEPTH:
        return REDACTED
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value, known_secrets=known_secrets)

    if _seen is None:
        _seen = set()

    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in _seen:
            return REDACTED
        _seen.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in value.items():
                ks = str(k)
                if ks.lower() in _SENSITIVE_HEADER_NAMES or ks.lower() in {
                    "password",
                    "passwd",
                    "secret",
                    "token",
                    "access_token",
                    "refresh_token",
                    "api_key",
                    "known_secrets",
                }:
                    out[ks] = REDACTED
                else:
                    out[ks] = redact_structure(
                        v,
                        known_secrets=known_secrets,
                        _seen=_seen,
                        _depth=_depth + 1,
                    )
            return out
        finally:
            _seen.discard(obj_id)

    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in _seen:
            return REDACTED
        _seen.add(obj_id)
        try:
            return [
                redact_structure(
                    item,
                    known_secrets=known_secrets,
                    _seen=_seen,
                    _depth=_depth + 1,
                )
                for item in value
            ]
        finally:
            _seen.discard(obj_id)

    return redact_text(str(value), known_secrets=known_secrets)


# ---------------------------------------------------------------------------
# Typed Domain Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OperationDescriptor:
    """Canonical representation of an HTTP or GraphQL operation."""

    operation_id: str
    method: str
    canonical_path_template: str
    object_identifiers: Mapping[str, Mapping[str, Any]] = field(default_factory=dict, repr=False)
    body_properties: tuple[str, ...] = ()
    graphql_operation_name: Optional[str] = None
    graphql_field: Optional[str] = None
    graphql_resolver: Optional[str] = None
    is_write: bool = False
    is_graphql_mutation: bool = False
    source: str = "crawl"
    action: str = "read"

    def __post_init__(self) -> None:
        op_id = _validate_str(self.operation_id, "operation_id", allow_empty=False)
        method = _validate_str(self.method, "method", allow_empty=False).upper()
        path_tpl = _validate_str(
            self.canonical_path_template, "canonical_path_template", allow_empty=False
        )
        if not path_tpl.startswith("/"):
            path_tpl = "/" + path_tpl
        source = _validate_str(self.source, "source", allow_empty=False)
        if source not in VALID_OPERATION_SOURCES:
            raise AuthorizationEngineValidationError(
                f"source must be one of {sorted(VALID_OPERATION_SOURCES)}"
            )
        is_write = _validate_bool(self.is_write, "is_write")
        is_gql_mut = _validate_bool(self.is_graphql_mutation, "is_graphql_mutation")
        if is_gql_mut:
            is_write = True
        action = _validate_str(self.action, "action", allow_empty=False)
        body_props = _validate_str_tuple(self.body_properties, "body_properties")
        gql_op = _validate_optional_str(self.graphql_operation_name, "graphql_operation_name")
        gql_field = _validate_optional_str(self.graphql_field, "graphql_field")
        gql_resolver = _validate_optional_str(self.graphql_resolver, "graphql_resolver")

        raw_ids = _validate_mapping(self.object_identifiers, "object_identifiers")
        validated_ids: dict[str, dict[str, Any]] = {}
        for i, (carrier, entries) in enumerate(raw_ids.items()):
            ck = _validate_str(carrier, "object_identifiers carrier", allow_empty=False)
            em = _validate_mapping(entries, f"object_identifiers{{#{i}}}")
            validated_ids[ck] = _validate_json_value(dict(em), f"object_identifiers{{#{i}}}")

        object.__setattr__(self, "operation_id", op_id)
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "canonical_path_template", path_tpl)
        object.__setattr__(self, "object_identifiers", validated_ids)
        object.__setattr__(self, "body_properties", body_props)
        object.__setattr__(self, "graphql_operation_name", gql_op)
        object.__setattr__(self, "graphql_field", gql_field)
        object.__setattr__(self, "graphql_resolver", gql_resolver)
        object.__setattr__(self, "is_write", is_write)
        object.__setattr__(self, "is_graphql_mutation", is_gql_mut)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "action", action)

    def operation_key(self) -> str:
        """Stable operation key independent of URL-name heuristics."""
        if self.source == "graphql" or self.graphql_field or self.graphql_resolver:
            gql_part = (
                self.graphql_resolver
                or self.graphql_field
                or self.graphql_operation_name
                or "anonymous"
            )
            kind = "mutation" if self.is_graphql_mutation else "query"
            return f"GRAPHQL:{kind}:{self.canonical_path_template}:{gql_part}"
        return f"{self.method}:{self.canonical_path_template}"


@dataclass(frozen=True)
class IdentityContext:
    """Actor identity context separating owner markers from secrets."""

    identity_id: str
    role: str
    tenant_id: str = "default"
    owner_markers: tuple[str, ...] = field(default=(), repr=False)
    known_secrets: tuple[str, ...] = field(default=(), repr=False)
    is_authenticated: bool = True

    def __post_init__(self) -> None:
        identity_id = _validate_str(self.identity_id, "identity_id", allow_empty=False)
        role = _validate_str(self.role, "role", allow_empty=False)
        tenant_id = _validate_str(self.tenant_id, "tenant_id", allow_empty=False)
        owner_markers = _validate_str_tuple(self.owner_markers, "owner_markers")
        known_secrets = _validate_str_tuple(self.known_secrets, "known_secrets")
        is_auth = _validate_bool(self.is_authenticated, "is_authenticated")
        object.__setattr__(self, "identity_id", identity_id)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "tenant_id", tenant_id)
        object.__setattr__(self, "owner_markers", owner_markers)
        object.__setattr__(self, "known_secrets", known_secrets)
        object.__setattr__(self, "is_authenticated", is_auth)


@dataclass(frozen=True)
class PolicyRule:
    """Expected authorization decision for an operation/actor/relationship."""

    operation_key: str
    decision: ExpectedDecision
    relationship: Optional[ActorRelationship] = None
    role: Optional[str] = None
    identity_id: Optional[str] = None
    allowed_properties: Optional[tuple[str, ...]] = None
    sensitive_properties: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        op_key = _validate_str(self.operation_key, "operation_key", allow_empty=False)
        decision = _validate_enum(self.decision, ExpectedDecision, "decision")
        rel = (
            None
            if self.relationship is None
            else _validate_enum(self.relationship, ActorRelationship, "relationship")
        )
        role = _validate_optional_str(self.role, "role")
        ident = _validate_optional_str(self.identity_id, "identity_id")
        allowed_props = (
            None
            if self.allowed_properties is None
            else _validate_str_tuple(self.allowed_properties, "allowed_properties")
        )
        sens_props = _validate_str_tuple(self.sensitive_properties, "sensitive_properties")
        object.__setattr__(self, "operation_key", op_key)
        object.__setattr__(self, "decision", decision)
        object.__setattr__(self, "relationship", rel)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "identity_id", ident)
        object.__setattr__(self, "allowed_properties", allowed_props)
        object.__setattr__(self, "sensitive_properties", sens_props)


class AuthorizationMatrix:
    """Expected policy matrix mapping operations and actors to decisions."""

    def __init__(self, rules: Sequence[PolicyRule] = ()) -> None:
        if isinstance(rules, (str, bytes)) or not isinstance(rules, Iterable):
            raise AuthorizationEngineValidationError("rules must be an iterable of PolicyRule")
        validated: list[PolicyRule] = []
        for idx, r in enumerate(rules):
            if not isinstance(r, PolicyRule):
                raise AuthorizationEngineValidationError(
                    f"rules[{idx}] must be PolicyRule, got {type(r).__name__}"
                )
            validated.append(r)
        self._rules: tuple[PolicyRule, ...] = tuple(validated)

    @property
    def rules(self) -> tuple[PolicyRule, ...]:
        return self._rules

    def match_rule(
        self,
        operation_key: str,
        identity: IdentityContext,
        relationship: ActorRelationship,
    ) -> Optional[PolicyRule]:
        """Return the most specific matching PolicyRule, or None."""
        best: Optional[PolicyRule] = None
        best_score = -1
        for rule in self._rules:
            if rule.operation_key != operation_key and rule.operation_key != "*":
                continue
            if rule.identity_id is not None and rule.identity_id != identity.identity_id:
                continue
            if rule.role is not None and rule.role != identity.role:
                continue
            if rule.relationship is not None and rule.relationship != relationship:
                continue
            score = (
                (8 if rule.operation_key == operation_key else 0)
                + (4 if rule.identity_id is not None else 0)
                + (2 if rule.role is not None else 0)
                + (1 if rule.relationship is not None else 0)
            )
            if score > best_score:
                best = rule
                best_score = score
        return best

    def resolve(
        self,
        operation_key: str,
        identity: IdentityContext,
        relationship: ActorRelationship,
    ) -> ExpectedDecision:
        rule = self.match_rule(operation_key, identity, relationship)
        return rule.decision if rule is not None else ExpectedDecision.UNKNOWN


@dataclass(frozen=True)
class WriteSafetyPolicy:
    """Strict opt-in safety gate with an atomically consumable write budget."""

    allow_write: bool = False
    test_data_marker: str = ""
    cleanup_contract: str = ""
    request_budget: int = 0
    _remaining_budget: int = field(init=False, repr=False, compare=False)
    _lock: threading.Lock = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        allow_write = _validate_bool(self.allow_write, "allow_write")
        marker = _validate_str(self.test_data_marker, "test_data_marker")
        cleanup = _validate_str(self.cleanup_contract, "cleanup_contract")
        budget = _validate_int(self.request_budget, "request_budget", min_value=0)
        object.__setattr__(self, "allow_write", allow_write)
        object.__setattr__(self, "test_data_marker", marker)
        object.__setattr__(self, "cleanup_contract", cleanup)
        object.__setattr__(self, "request_budget", budget)
        object.__setattr__(self, "_remaining_budget", budget)
        object.__setattr__(self, "_lock", threading.Lock())

    @property
    def remaining_budget(self) -> int:
        with self._lock:
            return self._remaining_budget

    def consume_budget(self, count: int = 1) -> tuple[bool, str]:
        """Atomically consume ``count`` units from the write request budget."""
        n = _validate_int(count, "count", min_value=1)
        with self._lock:
            if self._remaining_budget < n:
                return False, "write_budget_exhausted"
            object.__setattr__(self, "_remaining_budget", self._remaining_budget - n)
            return True, "write_permitted"


def is_write_permitted(
    operation: OperationDescriptor,
    policy: Optional[WriteSafetyPolicy],
    *,
    consume: bool = True,
) -> tuple[bool, str]:
    """Check (and by default atomically consume) write permission under policy."""
    if not isinstance(operation, OperationDescriptor):
        raise AuthorizationEngineValidationError("operation must be OperationDescriptor")
    if policy is not None and not isinstance(policy, WriteSafetyPolicy):
        raise AuthorizationEngineValidationError("policy must be WriteSafetyPolicy or None")
    if not operation.is_write and (
        operation.method in READ_ONLY_METHODS
        or (operation.source == "graphql" and not operation.is_graphql_mutation)
    ):
        return True, "read_only_default_eligible"
    if policy is None or not policy.allow_write:
        return False, "write_opt_in_required"
    if not policy.test_data_marker.strip():
        return False, "test_data_marker_required"
    if not policy.cleanup_contract.strip():
        return False, "cleanup_contract_required"
    if consume:
        return policy.consume_budget(1)
    if policy.remaining_budget <= 0:
        return False, "write_budget_exhausted"
    return True, "write_permitted"


@dataclass(frozen=True)
class BoplaMutationCandidate:
    """Single-property mutation candidate for BOPLA / mass-assignment checks."""

    operation_key: str
    property_name: str
    mutated_body: Mapping[str, Any]
    test_data_marker: str


def plan_bopla_mutations(
    operation: OperationDescriptor,
    base_body: Mapping[str, Any],
    candidate_properties: Mapping[str, Any],
    policy: Optional[WriteSafetyPolicy],
) -> list[BoplaMutationCandidate]:
    """Generate 1-field-at-a-time mutation candidates gated by WriteSafetyPolicy."""
    if not isinstance(operation, OperationDescriptor):
        raise AuthorizationEngineValidationError("operation must be OperationDescriptor")
    base_map = _validate_mapping(base_body, "base_body")
    props_map = _validate_mapping(candidate_properties, "candidate_properties")
    validated_base = _validate_json_value(dict(base_map), "base_body")
    validated_props = _validate_json_value(dict(props_map), "candidate_properties")

    # Pre-check policy without consuming before loop
    permitted, reason = is_write_permitted(operation, policy, consume=False)
    if not permitted:
        raise AuthorizationEngineValidationError(f"write mutation blocked: {reason}")
    assert policy is not None

    plans: list[BoplaMutationCandidate] = []
    for prop_name, prop_val in validated_props.items():
        ok, _ = is_write_permitted(operation, policy, consume=True)
        if not ok:
            break
        mutated = copy.deepcopy(validated_base)
        mutated[prop_name] = copy.deepcopy(prop_val)
        plans.append(
            BoplaMutationCandidate(
                operation_key=operation.operation_key(),
                property_name=prop_name,
                mutated_body=mutated,
                test_data_marker=policy.test_data_marker,
            )
        )
    return plans


# ---------------------------------------------------------------------------
# Deterministic Operation Extractors
# ---------------------------------------------------------------------------


def _canonicalize_path(path: str) -> tuple[str, dict[str, str]]:
    """Convert concrete numeric/UUID path segments to canonical placeholders."""
    clean = path.split("?", 1)[0].split("#", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    segments = [seg for seg in clean.split("/") if seg]
    out_segs: list[str] = []
    extracted_ids: dict[str, str] = {}
    id_idx = 0
    for seg in segments:
        if seg.startswith("{") and seg.endswith("}"):
            out_segs.append(seg)
            continue
        if _NUMERIC_SEGMENT_RE.match(seg) or _UUID_RE.match(seg) or _PREFIXED_ID_RE.match(seg):
            id_idx += 1
            param_name = f"id_{id_idx}"
            out_segs.append("{" + param_name + "}")
            extracted_ids[param_name] = seg
        else:
            out_segs.append(seg)
    return "/" + "/".join(out_segs), extracted_ids


def _tokenize_graphql(query: str) -> list[tuple[str, str]]:
    """Tokenize GraphQL while completely skipping comments and string literal contents."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(query)
    while i < n:
        if len(tokens) > _MAX_GRAPHQL_TOKENS:
            raise AuthorizationEngineValidationError(
                f"GraphQL document exceeds maximum token count ({_MAX_GRAPHQL_TOKENS})"
            )
        ch = query[i]
        # Whitespace & insignificant commas
        if ch in " \t\r\n,":
            i += 1
            continue
        # Line comment # ...
        if ch == "#":
            while i < n and query[i] not in ("\n", "\r"):
                i += 1
            continue
        # Block string """...""" (respects \""" escape)
        if query[i : i + 3] == '"""':
            i += 3
            closed = False
            while i < n:
                if query[i : i + 4] == '\\"""':
                    i += 4
                    continue
                if query[i : i + 3] == '"""':
                    i += 3
                    closed = True
                    break
                i += 1
            if not closed:
                raise AuthorizationEngineValidationError("GraphQL block string is not terminated")
            tokens.append(("STRING", ""))
            continue
        # Single-line string "..." (respects \\ and \" escapes)
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                c = query[i]
                i += 1
                if c == "\\" and i < n:
                    i += 1
                elif c == '"':
                    closed = True
                    break
                elif c in "\r\n":
                    break
            if not closed:
                raise AuthorizationEngineValidationError("GraphQL string is not terminated")
            tokens.append(("STRING", ""))
            continue
        # Spread operator ...
        if query[i : i + 3] == "...":
            tokens.append(("SPREAD", "..."))
            i += 3
            continue
        # Punctuators
        if ch in "{}():@$[]!=":
            tokens.append(("PUNCT", ch))
            i += 1
            continue
        # Names
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (query[i].isalnum() or query[i] == "_"):
                i += 1
            tokens.append(("NAME", query[start:i]))
            continue
        i += 1
    return tokens


def _parse_graphql_operations(
    tokens: Sequence[tuple[str, str]],
) -> list[tuple[str, Optional[str], Optional[str]]]:
    """Parse top-level GraphQL operations into (kind, op_name, first_root_field)."""
    ops: list[tuple[str, Optional[str], Optional[str]]] = []
    i = 0
    n = len(tokens)

    def _consume_selection_set(idx: int) -> tuple[int, Optional[str]]:
        """Consume a `{ ... }` block starting at ``idx`` and return (next_idx, first_root_field)."""
        if idx >= n or tokens[idx] != ("PUNCT", "{"):
            raise AuthorizationEngineValidationError("GraphQL selection set is missing")
        depth = 0
        paren_depth = 0
        first_field: Optional[str] = None
        while idx < n:
            kind, val = tokens[idx]
            if kind == "PUNCT" and val == "{":
                depth += 1
                idx += 1
                continue
            if kind == "PUNCT" and val == "}":
                depth -= 1
                idx += 1
                if depth == 0:
                    break
                continue
            if kind == "PUNCT" and val == "(":
                paren_depth += 1
                idx += 1
                continue
            if kind == "PUNCT" and val == ")":
                paren_depth = max(0, paren_depth - 1)
                idx += 1
                continue
            if depth == 1 and paren_depth == 0 and first_field is None:
                if kind == "SPREAD":
                    # Skip fragment spread `...Frag` or inline fragment `... on Type`
                    idx += 1
                    if idx < n and tokens[idx] == ("NAME", "on"):
                        idx += 2  # skip `on Type`
                    elif idx < n and tokens[idx][0] == "NAME":
                        idx += 1
                    continue
                if kind == "PUNCT" and val == "@":
                    # Skip directive `@dir`
                    idx += 2
                    continue
                if kind == "NAME":
                    # Handle alias `alias: realField`
                    if (
                        idx + 2 < n
                        and tokens[idx + 1] == ("PUNCT", ":")
                        and tokens[idx + 2][0] == "NAME"
                    ):
                        first_field = tokens[idx + 2][1]
                        idx += 3
                        continue
                    first_field = val
                    idx += 1
                    continue
            idx += 1
        if depth != 0:
            raise AuthorizationEngineValidationError("GraphQL selection set is not closed")
        return idx, first_field

    while i < n:
        tkind, tval = tokens[i]
        # Skip fragment definitions at top level
        if tkind == "NAME" and tval == "fragment":
            i += 1
            while i < n and tokens[i] != ("PUNCT", "{"):
                i += 1
            i, _ = _consume_selection_set(i)
            continue
        # Anonymous shorthand query `{ ... }`
        if tkind == "PUNCT" and tval == "{":
            i, root_field = _consume_selection_set(i)
            ops.append(("query", None, root_field))
            continue
        # Named/explicit operation `query|mutation|subscription [Name] ... { ... }`
        if tkind == "NAME" and tval.lower() in ("query", "mutation", "subscription"):
            op_kind = tval.lower()
            i += 1
            op_name: Optional[str] = None
            if i < n and tokens[i][0] == "NAME":
                op_name = tokens[i][1]
                i += 1
            # Advance to opening `{` of this operation's selection set (skipping parens/directives)
            pdepth = 0
            while i < n:
                k2, v2 = tokens[i]
                if k2 == "PUNCT" and v2 == "(":
                    pdepth += 1
                elif k2 == "PUNCT" and v2 == ")":
                    pdepth = max(0, pdepth - 1)
                elif pdepth == 0 and k2 == "PUNCT" and v2 == "{":
                    break
                i += 1
            i, root_field = _consume_selection_set(i)
            ops.append((op_kind, op_name, root_field))
            continue
        i += 1
    return ops


def extract_operation_from_openapi_item(
    *,
    method: str,
    path_template: str,
    operation_id: Optional[str] = None,
    parameters: Sequence[Mapping[str, Any]] = (),
    request_body_properties: Sequence[str] = (),
) -> OperationDescriptor:
    """Build an OperationDescriptor from an OpenAPI / Postman operation item."""
    m = _validate_str(method, "method", allow_empty=False).upper()
    pt = _validate_str(path_template, "path_template", allow_empty=False)
    if not pt.startswith("/"):
        pt = "/" + pt
    if isinstance(parameters, (str, bytes)) or not isinstance(parameters, Iterable):
        raise AuthorizationEngineValidationError(
            f"parameters must be an iterable of mappings, got {type(parameters).__name__}"
        )
    obj_ids: dict[str, dict[str, Any]] = {}
    for idx, p in enumerate(parameters):
        pm = _validate_mapping(p, f"parameters[{idx}]")
        loc = _validate_str(pm.get("in", "query"), f"parameters[{idx}].in", allow_empty=False)
        pname = _validate_str(pm.get("name", ""), f"parameters[{idx}].name", allow_empty=False)
        sample = pm.get("example", pm.get("default", ""))
        obj_ids.setdefault(loc, {})[pname] = _validate_json_value(sample, f"parameters[{idx}].example")
    is_write = m in WRITE_METHODS
    op_id = (
        _validate_str(operation_id, "operation_id", allow_empty=False)
        if operation_id is not None
        else f"{m.lower()}_{pt.strip('/').replace('/', '_') or 'root'}"
    )
    return OperationDescriptor(
        operation_id=op_id,
        method=m,
        canonical_path_template=pt,
        object_identifiers=obj_ids,
        body_properties=tuple(
            _validate_str_tuple(request_body_properties, "request_body_properties")
        ),
        is_write=is_write,
        source="openapi",
        action="write" if is_write else "read",
    )


def extract_operation_from_graphql_observation(
    *,
    endpoint_path: str,
    query: str,
    variables: Optional[Mapping[str, Any]] = None,
    operation_name: Optional[str] = None,
    resolver_name: Optional[str] = None,
) -> OperationDescriptor:
    """Build an OperationDescriptor from an observed GraphQL request without introspection."""
    path = _validate_str(endpoint_path, "endpoint_path", allow_empty=False)
    q = _validate_str(query, "query", allow_empty=False)
    op_name_arg = _validate_optional_str(operation_name, "operation_name")
    resolver_arg = _validate_optional_str(resolver_name, "resolver_name")

    if len(q) > _MAX_GRAPHQL_LENGTH:
        raise AuthorizationEngineValidationError(
            f"GraphQL query exceeds maximum length ({_MAX_GRAPHQL_LENGTH})"
        )
    tokens = _tokenize_graphql(q)
    parsed_ops = _parse_graphql_operations(tokens)
    if not parsed_ops:
        # 操作を解析できない文書から既定の query descriptor を作らない
        raise AuthorizationEngineValidationError("GraphQL document contains no operation")

    selected_kind = "query"
    selected_op_name: Optional[str] = None
    gql_field: Optional[str] = None

    if op_name_arg:
        matched = [op for op in parsed_ops if op[1] == op_name_arg]
        if not matched:
            raise AuthorizationEngineValidationError(
                "requested GraphQL operation_name not found in document"
            )
        selected_kind, selected_op_name, gql_field = matched[0]
    elif parsed_ops:
        muts = [op for op in parsed_ops if op[0] == "mutation"]
        if muts:
            selected_kind, selected_op_name, gql_field = muts[0]
        else:
            selected_kind, selected_op_name, gql_field = parsed_ops[0]

    final_op_name = op_name_arg or selected_op_name or gql_field or "anonymous"
    final_resolver = resolver_arg or gql_field or final_op_name
    is_mutation = selected_kind == "mutation"

    validated_vars: dict[str, Any] = {}
    if variables is not None:
        vm = _validate_mapping(variables, "variables")
        validated_vars = _validate_json_value(dict(vm), "variables")
    obj_ids = {"graphql_variables": validated_vars} if validated_vars else {}

    return OperationDescriptor(
        operation_id=f"graphql:{selected_kind}:{final_resolver}",
        method="POST",
        canonical_path_template=path if path.startswith("/") else "/" + path,
        object_identifiers=obj_ids,
        body_properties=tuple(sorted(validated_vars.keys())),
        graphql_operation_name=final_op_name,
        graphql_field=gql_field,
        graphql_resolver=final_resolver,
        is_write=is_mutation,
        is_graphql_mutation=is_mutation,
        source="graphql",
        action="write" if is_mutation else "read",
    )


def extract_operation_from_http_observation(
    *,
    method: str,
    url: str,
    source: str = "crawl",
    json_body: Optional[Mapping[str, Any]] = None,
    form_body: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
    operation_id: Optional[str] = None,
) -> OperationDescriptor:
    """Build an OperationDescriptor from an observed HTTP request (crawl/HAR/forced_browsing)."""
    m = _validate_str(method, "method", allow_empty=False).upper()
    raw_url = _validate_url(url, "url", allow_empty=False)
    parts = urlsplit(raw_url)
    path_tpl, path_ids = _canonicalize_path(parts.path or "/")
    obj_ids: dict[str, dict[str, Any]] = {}
    if path_ids:
        obj_ids["path"] = path_ids
    query_pairs = dict(parse_qsl(parts.query, keep_blank_values=True))
    if query_pairs:
        obj_ids["query"] = query_pairs
    body_props: list[str] = []
    if json_body is not None:
        jm = _validate_mapping(json_body, "json_body")
        vb = _validate_json_value(dict(jm), "json_body")
        obj_ids["json_body"] = vb
        body_props.extend(sorted(vb.keys()))
    if form_body is not None:
        fm = _validate_mapping(form_body, "form_body")
        vf = _validate_json_value(dict(fm), "form_body")
        obj_ids["form"] = vf
        body_props.extend(sorted(vf.keys()))
    if headers is not None:
        vh = _validate_headers(headers, "headers")
        id_hdrs = {
            k: v
            for k, v in vh.items()
            if k.lower() not in _SENSITIVE_HEADER_NAMES
            and ("id" in k.lower() or "tenant" in k.lower() or "account" in k.lower())
        }
        if id_hdrs:
            obj_ids["header"] = id_hdrs

    is_write = m in WRITE_METHODS
    op_id = (
        _validate_str(operation_id, "operation_id", allow_empty=False)
        if operation_id is not None
        else f"{m.lower()}_{path_tpl.strip('/').replace('/', '_') or 'root'}"
    )
    return OperationDescriptor(
        operation_id=op_id,
        method=m,
        canonical_path_template=path_tpl,
        object_identifiers=obj_ids,
        body_properties=tuple(dict.fromkeys(body_props)),
        is_write=is_write,
        source=source,
        action="write" if is_write else "read",
    )


# ---------------------------------------------------------------------------
# Type-Preserving ID Swapper
# ---------------------------------------------------------------------------


class TypePreservingIdSwapper:
    """Swaps object identifiers across carriers while preserving original types."""

    @staticmethod
    def _validate_replacement_scalar(replacement: Any) -> int | str:
        if replacement is None or isinstance(replacement, bool):
            raise AuthorizationEngineValidationError(
                "replacement ID must be a valid 63-bit int or non-empty str"
            )
        if isinstance(replacement, int):
            return _validate_int(replacement, "replacement")
        if isinstance(replacement, str):
            return _validate_str(replacement, "replacement", allow_empty=False)
        raise AuthorizationEngineValidationError(
            f"replacement ID must be 63-bit int or str, got {type(replacement).__name__}"
        )

    @classmethod
    def swap_value(cls, original: Any, replacement: Any) -> Any:
        if isinstance(original, bool):
            raise AuthorizationEngineValidationError("cannot swap boolean as object ID")
        validated_rep = cls._validate_replacement_scalar(replacement)

        if isinstance(original, int):
            if isinstance(validated_rep, int):
                return validated_rep
            if validated_rep.strip().lstrip("-").isdigit():
                return _validate_int(int(validated_rep.strip()), "replacement")
            raise AuthorizationEngineValidationError(
                "cannot preserve int type for replacement"
            )

        if isinstance(original, str):
            rep_str = str(validated_rep)
            if _UUID_RE.match(original):
                if not _UUID_RE.match(rep_str):
                    raise AuthorizationEngineValidationError(
                        "cannot preserve UUID type for replacement"
                    )
                return rep_str
            m = _PREFIXED_ID_RE.match(original)
            if m and not _PREFIXED_ID_RE.match(rep_str):
                return f"{m.group(1)}{rep_str}"
            return rep_str

        raise AuthorizationEngineValidationError(
            f"unsupported original ID type: {type(original).__name__}"
        )

    @classmethod
    def _swap_mapping_recursive(
        cls,
        data: Any,
        target_keys: frozenset[str],
        replacement: Any,
        *,
        _seen: Optional[set[int]] = None,
        _depth: int = 0,
    ) -> Any:
        if _depth > _MAX_NESTING_DEPTH:
            raise AuthorizationEngineValidationError("nested structure exceeds max depth")
        if _seen is None:
            _seen = set()
        if isinstance(data, Mapping):
            obj_id = id(data)
            if obj_id in _seen:
                raise AuthorizationEngineValidationError("circular reference in swap input")
            _seen.add(obj_id)
            try:
                out: dict[str, Any] = {}
                for k, v in data.items():
                    if k in target_keys and isinstance(v, (int, str)) and not isinstance(v, bool):
                        out[k] = cls.swap_value(v, replacement)
                    else:
                        out[k] = cls._swap_mapping_recursive(
                            v, target_keys, replacement, _seen=_seen, _depth=_depth + 1
                        )
                return out
            finally:
                _seen.discard(obj_id)
        if isinstance(data, list):
            obj_id = id(data)
            if obj_id in _seen:
                raise AuthorizationEngineValidationError("circular reference in swap input")
            _seen.add(obj_id)
            try:
                return [
                    cls._swap_mapping_recursive(
                        item, target_keys, replacement, _seen=_seen, _depth=_depth + 1
                    )
                    for item in data
                ]
            finally:
                _seen.discard(obj_id)
        return copy.deepcopy(data)

    @classmethod
    def swap_request(
        cls,
        *,
        path: Optional[str] = None,
        source_path_id: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
        form: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        graphql_variables: Optional[Mapping[str, Any]] = None,
        target_keys: Sequence[str] = ("id", "order_id", "user_id", "account_id", "tenant_id"),
        replacement: Any = None,
    ) -> dict[str, Any]:
        """Return a new request-carrier dict with target IDs swapped without mutating inputs."""
        replacement = cls._validate_replacement_scalar(replacement)
        key_set = frozenset(_validate_str_tuple(target_keys, "target_keys"))
        result: dict[str, Any] = {}
        if path is not None:
            p = _validate_str(path, "path", allow_empty=False)
            if source_path_id is not None:
                src = _validate_str(source_path_id, "source_path_id", allow_empty=False)
                swapped_seg = str(cls.swap_value(src, replacement))
                # Whole-segment-only replacement (never corrupt e.g. /v1/orders/1 -> /v2/orders/1)
                segs = p.split("/")
                replaced = False
                new_segs: list[str] = []
                for seg in segs:
                    if not replaced and seg == src:
                        new_segs.append(swapped_seg)
                        replaced = True
                    else:
                        new_segs.append(seg)
                result["path"] = "/".join(new_segs)
            else:
                result["path"] = p
        if query is not None:
            qm = _validate_mapping(query, "query")
            result["query"] = cls._swap_mapping_recursive(
                _validate_json_value(dict(qm), "query"), key_set, replacement
            )
        if form is not None:
            fm = _validate_mapping(form, "form")
            result["form"] = cls._swap_mapping_recursive(
                _validate_json_value(dict(fm), "form"), key_set, replacement
            )
        if json_body is not None:
            jm = _validate_mapping(json_body, "json_body")
            result["json_body"] = cls._swap_mapping_recursive(
                _validate_json_value(dict(jm), "json_body"), key_set, replacement
            )
        if headers is not None:
            vh = _validate_headers(headers, "headers")
            out_hdrs: dict[str, str] = {}
            lower_targets = {k.lower() for k in key_set}
            for k, v in vh.items():
                if k.lower() in lower_targets:
                    out_hdrs[k] = str(cls.swap_value(v, replacement))
                else:
                    out_hdrs[k] = v
            result["headers"] = out_hdrs
        if graphql_variables is not None:
            gm = _validate_mapping(graphql_variables, "graphql_variables")
            result["graphql_variables"] = cls._swap_mapping_recursive(
                _validate_json_value(dict(gm), "graphql_variables"),
                key_set,
                replacement,
            )
        return result


# ---------------------------------------------------------------------------
# Response Observation & Soft-404 / SPA-Shell / Login Classifier
# ---------------------------------------------------------------------------


def classify_soft_404_or_shell(
    status_code: int,
    headers: Mapping[str, str],
    body: str,
    *,
    baseline_body: Optional[str] = None,
) -> tuple[bool, str]:
    """Pure classifier detecting login pages, SPA fallback shells, and soft-404s."""
    if status_code < 200 or status_code >= 300:
        return False, "non_2xx"
    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
            break
    sample = body[:8192]
    if "html" in ctype or "<html" in sample.lower() or "<!doctype html" in sample.lower():
        if _LOGIN_OR_SHELL_RE.search(sample):
            return True, "html_login_or_spa_shell"
    if _SOFT_404_RE.search(sample):
        return True, "soft_404_body_marker"
    if baseline_body:
        ratio = SequenceMatcher(None, sample[:2048], baseline_body[:2048]).ratio()
        if ratio >= 0.92:
            return True, "soft_404_baseline_similarity"
    return False, "clean_2xx"


def _extract_json_properties(payload: Any, *, prefix: str = "", _depth: int = 0) -> set[str]:
    if _depth > _MAX_NESTING_DEPTH or not isinstance(payload, Mapping):
        return set()
    props: set[str] = set()
    for k, v in payload.items():
        full = f"{prefix}.{k}" if prefix else k
        props.add(full)
        if isinstance(v, Mapping):
            props.update(_extract_json_properties(v, prefix=full, _depth=_depth + 1))
    return props


def _json_contains_exact_value(payload: Any, target: str, *, _depth: int = 0) -> bool:
    """Check whether ``target`` appears as an exact scalar value in ``payload``."""
    if _depth > _MAX_NESTING_DEPTH or payload is None:
        return False
    if isinstance(payload, bool):
        return False
    if isinstance(payload, str):
        return payload == target
    if isinstance(payload, int):
        return str(payload) == target
    if isinstance(payload, Mapping):
        return any(
            _json_contains_exact_value(v, target, _depth=_depth + 1)
            for v in payload.values()
        )
    if isinstance(payload, (list, tuple)):
        return any(
            _json_contains_exact_value(item, target, _depth=_depth + 1)
            for item in payload
        )
    return False


@dataclass(frozen=True)
class ResponseObservation:
    """Observed response and independent state axes for an evaluation."""

    status_code: int
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    body: str = field(default="", repr=False)
    json_payload: Optional[Mapping[str, Any]] = field(default=None, repr=False)
    observed_object_ids: tuple[str, ...] = field(default=(), repr=False)
    observed_owner_markers: tuple[str, ...] = field(default=(), repr=False)
    response_properties: tuple[str, ...] = ()
    state_delta_confirmed: bool = False
    state_before_hash: Optional[str] = None
    state_after_hash: Optional[str] = None
    # 省略した軸は UNKNOWN（認証済み・有効・前提充足とは見なさない＝fail-closed）
    auth_state: AuthState = AuthState.UNKNOWN
    token_validity: TokenValidity = TokenValidity.UNKNOWN
    precondition_state: PreconditionState = PreconditionState.UNKNOWN
    denial_reason: Optional[str] = field(default=None, repr=False)
    soft_404_baseline_body: Optional[str] = field(default=None, repr=False)
    graphql_field_responses: Optional[Mapping[str, Any]] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        sc = _validate_int(self.status_code, "status_code", min_value=100, max_value=599)
        hdrs = _validate_headers(self.headers, "headers")
        body = _validate_str(self.body, "body")
        jp: Optional[dict[str, Any]] = None
        if self.json_payload is not None:
            jpm = _validate_mapping(self.json_payload, "json_payload")
            jp = _validate_json_value(dict(jpm), "json_payload")
        obj_ids = _validate_str_tuple(self.observed_object_ids, "observed_object_ids")
        markers = _validate_str_tuple(self.observed_owner_markers, "observed_owner_markers")
        props = _validate_str_tuple(self.response_properties, "response_properties")
        if not props and jp is not None:
            props = tuple(sorted(_extract_json_properties(jp)))
        delta = _validate_bool(self.state_delta_confirmed, "state_delta_confirmed")
        bh = _validate_optional_str(self.state_before_hash, "state_before_hash")
        ah = _validate_optional_str(self.state_after_hash, "state_after_hash")
        if not delta and bh and ah and bh != ah:
            delta = True
        auth_st = _validate_enum(self.auth_state, AuthState, "auth_state")
        tok_val = _validate_enum(self.token_validity, TokenValidity, "token_validity")
        pre_st = _validate_enum(self.precondition_state, PreconditionState, "precondition_state")
        denial = _validate_optional_str(self.denial_reason, "denial_reason")
        s404 = _validate_optional_str(self.soft_404_baseline_body, "soft_404_baseline_body")
        gql_res: Optional[dict[str, Any]] = None
        if self.graphql_field_responses is not None:
            gqlm = _validate_mapping(self.graphql_field_responses, "graphql_field_responses")
            gql_res = _validate_json_value(dict(gqlm), "graphql_field_responses")

        object.__setattr__(self, "status_code", sc)
        object.__setattr__(self, "headers", hdrs)
        object.__setattr__(self, "body", body)
        object.__setattr__(self, "json_payload", jp)
        object.__setattr__(self, "observed_object_ids", obj_ids)
        object.__setattr__(self, "observed_owner_markers", markers)
        object.__setattr__(self, "response_properties", props)
        object.__setattr__(self, "state_delta_confirmed", delta)
        object.__setattr__(self, "state_before_hash", bh)
        object.__setattr__(self, "state_after_hash", ah)
        object.__setattr__(self, "auth_state", auth_st)
        object.__setattr__(self, "token_validity", tok_val)
        object.__setattr__(self, "precondition_state", pre_st)
        object.__setattr__(self, "denial_reason", denial)
        object.__setattr__(self, "soft_404_baseline_body", s404)
        object.__setattr__(self, "graphql_field_responses", gql_res)


# ---------------------------------------------------------------------------
# Evaluation Request, Result, Coverage & Engine
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizationEvaluationRequest:
    """Typed input to AuthorizationEngine.evaluate()."""

    operation: OperationDescriptor
    actor: IdentityContext
    relationship: ActorRelationship
    target_resource_id: str
    observation: ResponseObservation
    control_observation: Optional[ResponseObservation] = None
    owner_identity: Optional[IdentityContext] = None
    workflow_state: str = "default"
    write_policy: Optional[WriteSafetyPolicy] = None
    request_url: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.operation, OperationDescriptor):
            raise AuthorizationEngineValidationError("operation must be OperationDescriptor")
        if not isinstance(self.actor, IdentityContext):
            raise AuthorizationEngineValidationError("actor must be IdentityContext")
        rel = _validate_enum(self.relationship, ActorRelationship, "relationship")
        res_id = _validate_str(self.target_resource_id, "target_resource_id", allow_empty=False)
        if not isinstance(self.observation, ResponseObservation):
            raise AuthorizationEngineValidationError("observation must be ResponseObservation")
        if self.control_observation is not None and not isinstance(
            self.control_observation, ResponseObservation
        ):
            raise AuthorizationEngineValidationError(
                "control_observation must be ResponseObservation or None"
            )
        if self.owner_identity is not None and not isinstance(self.owner_identity, IdentityContext):
            raise AuthorizationEngineValidationError(
                "owner_identity must be IdentityContext or None"
            )
        wf = _validate_str(self.workflow_state, "workflow_state", allow_empty=False)
        if self.write_policy is not None and not isinstance(self.write_policy, WriteSafetyPolicy):
            raise AuthorizationEngineValidationError("write_policy must be WriteSafetyPolicy or None")
        req_url = _validate_url(self.request_url, "request_url")
        object.__setattr__(self, "relationship", rel)
        object.__setattr__(self, "target_resource_id", res_id)
        object.__setattr__(self, "workflow_state", wf)
        object.__setattr__(self, "request_url", req_url)

    def composite_key(self) -> tuple[str, ...]:
        return (
            self.operation.operation_id,
            self.operation.method,
            self.operation.canonical_path_template,
            self.actor.identity_id,
            self.actor.role,
            self.actor.tenant_id,
            self.target_resource_id,
            self.operation.action,
            self.workflow_state,
            self.relationship.value,
        )


@dataclass(frozen=True)
class AuthorizationEvaluationResult:
    """Redacted, auditable evaluation result."""

    composite_key: tuple[str, ...]
    operation_key: str
    verdict: AuthorizationVerdict
    expected_policy: ExpectedDecision
    auth_state: AuthState
    token_validity: TokenValidity
    precondition_state: PreconditionState
    reachability_state: ReachabilityState
    execution_outcome: ExecutionOutcome
    reason: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    diagnostics: Mapping[str, Any] = field(default_factory=dict)
    request_url: str = ""
    # (operation_key, *composite_key) と同じ並び。伏せ字にした要素だけ非可逆な鍵付きハッシュ、
    # それ以外は空文字。表示用の伏せ字が同じでも元の値が違う結果を dedup で潰さないために使う。
    secret_digests: tuple[str, ...] = field(default=(), repr=False)

    @property
    def is_vulnerable(self) -> bool:
        return self.verdict in VULNERABLE_VERDICTS

    @property
    def is_inconclusive(self) -> bool:
        return self.verdict in INCONCLUSIVE_VERDICTS

    def to_dict(self) -> dict[str, Any]:
        return {
            "composite_key": list(self.composite_key),
            "operation_key": self.operation_key,
            "verdict": self.verdict.value,
            "is_vulnerable": self.is_vulnerable,
            "is_inconclusive": self.is_inconclusive,
            "expected_policy": self.expected_policy.value,
            "auth_state": self.auth_state.value,
            "token_validity": self.token_validity.value,
            "precondition_state": self.precondition_state.value,
            "reachability_state": self.reachability_state.value,
            "execution_outcome": self.execution_outcome.value,
            "reason": self.reason,
            "evidence": copy.deepcopy(dict(self.evidence)),
            "diagnostics": copy.deepcopy(dict(self.diagnostics)),
            "request_url": self.request_url,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)


@dataclass(frozen=True)
class BatchEvaluationResult:
    """Aggregated result of evaluating multiple candidates without first-hit stop."""

    results: tuple[AuthorizationEvaluationResult, ...]

    @property
    def findings(self) -> tuple[AuthorizationEvaluationResult, ...]:
        return tuple(r for r in self.results if r.is_vulnerable)

    @property
    def inconclusive(self) -> tuple[AuthorizationEvaluationResult, ...]:
        return tuple(r for r in self.results if r.is_inconclusive)

    @property
    def denied_confirmed(self) -> tuple[AuthorizationEvaluationResult, ...]:
        return tuple(
            r for r in self.results if r.verdict == AuthorizationVerdict.DENIED_CONFIRMED
        )

    def coverage_summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for r in self.results:
            counts[r.verdict.value] = counts.get(r.verdict.value, 0) + 1
        return {
            "total_evaluated": len(self.results),
            "vulnerable_count": len(self.findings),
            "denied_confirmed_count": len(self.denied_confirmed),
            "inconclusive_count": len(self.inconclusive),
            "verdict_counts": counts,
        }


def _secret_digest(value: str) -> str:
    """秘密を含む値の非可逆な識別子（プロセス内鍵の HMAC。鍵なしハッシュは総当たりで戻せる）。"""
    # 鍵はプロセスごと。run を跨ぐ dedup が要るなら呼び出し側から鍵を渡す。
    return "hmac:" + hmac.new(_DEDUP_HMAC_KEY, value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


class AuthorizationEngine:
    """Pure deterministic differential authorization verifier."""

    def __init__(self, matrix: AuthorizationMatrix) -> None:
        if not isinstance(matrix, AuthorizationMatrix):
            raise AuthorizationEngineValidationError("matrix must be AuthorizationMatrix")
        self._matrix = matrix

    @staticmethod
    def _collect_secrets(req: AuthorizationEvaluationRequest) -> tuple[str, ...]:
        secrets: list[str] = list(req.actor.known_secrets)
        if req.owner_identity is not None:
            secrets.extend(req.owner_identity.known_secrets)
        secrets.extend(_extract_carrier_secrets(req.observation.headers, req.request_url))
        if req.control_observation is not None:
            secrets.extend(_extract_carrier_secrets(req.control_observation.headers))
        return tuple(s for s in secrets if s)

    @staticmethod
    def _control_is_valid(control: Optional[ResponseObservation]) -> bool:
        if control is None:
            return False
        if not (200 <= control.status_code < 300):
            return False
        if control.auth_state != AuthState.AUTHENTICATED:
            return False
        if control.token_validity != TokenValidity.VALID:
            return False
        if control.precondition_state != PreconditionState.MET:
            return False
        is_shell, _ = classify_soft_404_or_shell(
            control.status_code,
            control.headers,
            control.body,
            baseline_body=control.soft_404_baseline_body,
        )
        return not is_shell

    @staticmethod
    def _find_concrete_evidence(
        req: AuthorizationEvaluationRequest,
        rule: Optional[PolicyRule],
    ) -> dict[str, Any]:
        obs = req.observation
        evidence: dict[str, Any] = {}

        # 1. Exact structured object ID match (NEVER raw substring containment)
        if req.target_resource_id in obs.observed_object_ids or (
            obs.json_payload is not None
            and _json_contains_exact_value(obs.json_payload, req.target_resource_id)
        ):
            evidence["target_object_id_match"] = req.target_resource_id

        # 2. Owner marker match (structured observed markers or exact JSON values)
        owner_markers = (
            req.owner_identity.owner_markers if req.owner_identity is not None else ()
        )
        matched_markers = [
            m
            for m in owner_markers
            if m
            and (
                m in obs.observed_owner_markers
                or (
                    obs.json_payload is not None
                    and _json_contains_exact_value(obs.json_payload, m)
                )
            )
        ]
        if matched_markers:
            evidence["owner_marker_match"] = matched_markers

        # 3. State delta confirmed
        if obs.state_delta_confirmed:
            evidence["state_delta_confirmed"] = True

        # 4. GraphQL field/resolver data exposed
        gql_field = req.operation.graphql_field or req.operation.graphql_resolver
        if gql_field and obs.graphql_field_responses:
            val = obs.graphql_field_responses.get(gql_field)
            if val is not None:
                evidence["graphql_field_data_exposed"] = gql_field

        # 5. BOPLA sensitive / excessive property exposure
        exposed_sensitive: list[str] = []
        obs_props = set(obs.response_properties)
        if rule is not None:
            allowed_set = set(rule.allowed_properties) if rule.allowed_properties is not None else None
            if rule.sensitive_properties:
                for prop in sorted(obs_props & set(rule.sensitive_properties)):
                    if allowed_set is None or prop not in allowed_set:
                        exposed_sensitive.append(prop)
            if allowed_set is not None:
                for prop in sorted(obs_props - allowed_set):
                    if prop not in exposed_sensitive:
                        exposed_sensitive.append(prop)
        if exposed_sensitive:
            evidence["sensitive_schema_fields_exposed"] = exposed_sensitive

        return evidence

    def _make_result(
        self,
        req: AuthorizationEvaluationRequest,
        *,
        verdict: AuthorizationVerdict,
        expected_policy: ExpectedDecision,
        reachability_state: ReachabilityState,
        execution_outcome: ExecutionOutcome,
        reason: str,
        evidence: Mapping[str, Any],
        diagnostics: Mapping[str, Any],
    ) -> AuthorizationEvaluationResult:
        secrets = self._collect_secrets(req)
        raw_parts = (req.operation.operation_key(), *req.composite_key())
        redacted_parts = tuple(redact_text(part, known_secrets=secrets) for part in raw_parts)
        digests = tuple(
            "" if red == raw else _secret_digest(raw)
            for raw, red in zip(raw_parts, redacted_parts)
        )
        redacted_op_key, *composite_list = redacted_parts
        redacted_composite = tuple(composite_list)
        redacted_reason = redact_text(reason, known_secrets=secrets)
        redacted_evidence = redact_structure(dict(evidence), known_secrets=secrets)
        redacted_diag = redact_structure(dict(diagnostics), known_secrets=secrets)
        redacted_url = (
            redact_text(_redact_url(req.request_url), known_secrets=secrets)
            if req.request_url
            else redact_text(req.operation.canonical_path_template, known_secrets=secrets)
        )
        return AuthorizationEvaluationResult(
            composite_key=redacted_composite,
            operation_key=redacted_op_key,
            verdict=verdict,
            expected_policy=expected_policy,
            auth_state=req.observation.auth_state,
            token_validity=req.observation.token_validity,
            precondition_state=req.observation.precondition_state,
            reachability_state=reachability_state,
            execution_outcome=execution_outcome,
            reason=redacted_reason,
            evidence=redacted_evidence,
            diagnostics=redacted_diag,
            request_url=redacted_url,
            secret_digests=digests if any(digests) else (),
        )

    def evaluate(self, request: AuthorizationEvaluationRequest) -> AuthorizationEvaluationResult:
        """Evaluate a single AuthorizationEvaluationRequest deterministically."""
        if not isinstance(request, AuthorizationEvaluationRequest):
            raise AuthorizationEngineValidationError(
                "request must be AuthorizationEvaluationRequest"
            )
        op = request.operation
        obs = request.observation
        op_key = op.operation_key()
        rule = self._matrix.match_rule(op_key, request.actor, request.relationship)
        expected = rule.decision if rule is not None else ExpectedDecision.UNKNOWN

        # 1. Write safety gate (consumes budget atomically for write ops)
        write_ok, write_reason = is_write_permitted(op, request.write_policy, consume=True)
        if not write_ok:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_PRECONDITION_UNMET,
                expected_policy=expected,
                reachability_state=ReachabilityState.UNKNOWN,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason=f"Write operation gated by safety policy: {write_reason}",
                evidence={},
                diagnostics={"write_gate_reason": write_reason},
            )

        # 2. Independent non-negative axis checks (fail closed on expired/unmet/UNKNOWN)
        if obs.token_validity in (TokenValidity.EXPIRED, TokenValidity.MISSING):
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_TOKEN_EXPIRED,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.DENIED,
                reason=f"Request rejected due to token validity state: {obs.token_validity.value}",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )
        if obs.token_validity == TokenValidity.UNKNOWN:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason="Token validity state is UNKNOWN; failing closed",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        if obs.auth_state in (AuthState.AUTH_FAILED, AuthState.EXPIRED):
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_AUTH_FAILED,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.DENIED,
                reason=f"Actor authentication state is {obs.auth_state.value}",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )
        if obs.auth_state == AuthState.UNKNOWN:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason="Actor authentication state is UNKNOWN; failing closed",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )
        # 関係・actor・観測の認証状態が食い違う入力は確証に使わない
        is_unauth = request.relationship == ActorRelationship.UNAUTH
        expected_auth = AuthState.UNAUTHENTICATED if is_unauth else AuthState.AUTHENTICATED
        if obs.auth_state != expected_auth or request.actor.is_authenticated == is_unauth:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason="Authentication state contradicts actor relationship; failing closed",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        if obs.precondition_state == PreconditionState.UNMET:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_PRECONDITION_UNMET,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.DENIED,
                reason="Workflow or state precondition was unmet",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )
        if obs.precondition_state == PreconditionState.UNKNOWN:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason="Workflow or state precondition is UNKNOWN; failing closed",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # 3. Soft-404 / SPA shell / login-page 200 filter
        is_shell, shell_reason = classify_soft_404_or_shell(
            obs.status_code,
            obs.headers,
            obs.body,
            baseline_body=obs.soft_404_baseline_body,
        )
        if is_shell:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_SOFT_404_OR_SHELL,
                expected_policy=expected,
                reachability_state=ReachabilityState.SOFT_404_OR_SHELL,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason=f"HTTP 200 response classified as non-resource shell: {shell_reason}",
                evidence={},
                diagnostics={"status_code": obs.status_code, "shell_reason": shell_reason},
            )

        # 4. Unknown expected policy must NEVER fabricate a vulnerable finding
        if expected == ExpectedDecision.UNKNOWN:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.OUT_OF_POLICY_EVIDENCE,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=(
                    ExecutionOutcome.ALLOWED
                    if 200 <= obs.status_code < 300
                    else ExecutionOutcome.DENIED
                ),
                reason="Expected authorization policy is UNKNOWN; refusing ungrounded verdict",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # 5. 3xx redirects NEVER confirm VULNERABLE_* or DENIED_CONFIRMED
        if 300 <= obs.status_code < 400:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.UNKNOWN,
                execution_outcome=ExecutionOutcome.UNKNOWN,
                reason=f"HTTP {obs.status_code} redirect cannot confirm authorization outcome",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # 6. Explicit denial handling (4xx / 5xx)
        if 400 <= obs.status_code < 500:
            if (
                obs.denial_reason == "unknown"
                or obs.token_validity != TokenValidity.VALID
                or obs.precondition_state != PreconditionState.MET
            ):
                return self._make_result(
                    request,
                    verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                    expected_policy=expected,
                    reachability_state=ReachabilityState.REACHABLE,
                    execution_outcome=ExecutionOutcome.DENIED,
                    reason="Denial reason or prerequisite axis is unknown; cannot confirm clean negative",
                    evidence={},
                    diagnostics={"status_code": obs.status_code, "denial_reason": obs.denial_reason},
                )
            if not self._control_is_valid(request.control_observation):
                return self._make_result(
                    request,
                    verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                    expected_policy=expected,
                    reachability_state=ReachabilityState.REACHABLE,
                    execution_outcome=ExecutionOutcome.DENIED,
                    reason="Missing or invalid control baseline; cannot confirm clean negative",
                    evidence={},
                    diagnostics={"status_code": obs.status_code, "denial_reason": obs.denial_reason},
                )
            if obs.status_code in (401, 403):
                return self._make_result(
                    request,
                    verdict=AuthorizationVerdict.DENIED_CONFIRMED,
                    expected_policy=expected,
                    reachability_state=ReachabilityState.REACHABLE,
                    execution_outcome=ExecutionOutcome.DENIED,
                    reason=f"Authorization denial confirmed with HTTP {obs.status_code}",
                    evidence={},
                    diagnostics={"status_code": obs.status_code},
                )
            # 404 is only DENIED_CONFIRMED with valid control proving existence AND explicit denial reason
            if (
                obs.status_code == 404
                and obs.denial_reason in ("authorization_denied", "not_found_as_deny")
            ):
                return self._make_result(
                    request,
                    verdict=AuthorizationVerdict.DENIED_CONFIRMED,
                    expected_policy=expected,
                    reachability_state=ReachabilityState.REACHABLE,
                    execution_outcome=ExecutionOutcome.DENIED,
                    reason="Authorization denial confirmed via HTTP 404 with valid control baseline",
                    evidence={},
                    diagnostics={"status_code": obs.status_code, "denial_reason": obs.denial_reason},
                )
            # 400, 404 (without control/denial), 409, 429, etc. are NEVER DENIED_CONFIRMED
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.DENIED,
                reason=f"Ambiguous HTTP {obs.status_code} response cannot confirm clean authorization denial",
                evidence={},
                diagnostics={"status_code": obs.status_code, "denial_reason": obs.denial_reason},
            )

        if obs.status_code >= 500 or obs.status_code < 200:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.ERROR,
                reason=f"Non-2xx HTTP {obs.status_code}; inconclusive",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # 7. Clean HTTP 2xx evaluation
        evidence = self._find_concrete_evidence(request, rule)

        # BOPLA check can apply when operation access itself is ALLOW
        if expected == ExpectedDecision.ALLOW:
            if "sensitive_schema_fields_exposed" in evidence:
                if not self._control_is_valid(request.control_observation):
                    return self._make_result(
                        request,
                        verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                        expected_policy=expected,
                        reachability_state=ReachabilityState.REACHABLE,
                        execution_outcome=ExecutionOutcome.ALLOWED,
                        reason="BOPLA property exposure requires a valid control baseline observation",
                        evidence={},
                        diagnostics={"status_code": obs.status_code},
                    )
                return self._make_result(
                    request,
                    verdict=AuthorizationVerdict.VULNERABLE_BOPLA,
                    expected_policy=expected,
                    reachability_state=ReachabilityState.REACHABLE,
                    execution_outcome=ExecutionOutcome.ALLOWED,
                    reason="Excessive sensitive properties exposed beyond role policy",
                    evidence=evidence,
                    diagnostics={"status_code": obs.status_code},
                )
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.OUT_OF_POLICY_EVIDENCE,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.ALLOWED,
                reason="Expected ALLOW policy satisfied with no excessive property exposure",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # expected == ExpectedDecision.DENY and clean HTTP 2xx
        if not self._control_is_valid(request.control_observation):
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.ALLOWED,
                reason="Missing or invalid authorized control baseline observation",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        if not evidence:
            return self._make_result(
                request,
                verdict=AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
                expected_policy=expected,
                reachability_state=ReachabilityState.REACHABLE,
                execution_outcome=ExecutionOutcome.ALLOWED,
                reason="HTTP 2xx observed without concrete owner, object ID, schema, or state-delta proof",
                evidence={},
                diagnostics={"status_code": obs.status_code},
            )

        # Determine specific vulnerability class
        if op.source == "forced_browsing":
            verdict = AuthorizationVerdict.VULNERABLE_FORCED_BROWSING
            reason = "Forced browsing confirmed access to restricted resource outside policy"
        elif request.relationship == ActorRelationship.UNAUTH:
            verdict = AuthorizationVerdict.VULNERABLE_UNAUTH
            reason = "Unauthenticated access confirmed against authorized control baseline"
        elif request.relationship in (
            ActorRelationship.SAME_ROLE_OTHER,
            ActorRelationship.CROSS_TENANT,
        ):
            verdict = AuthorizationVerdict.VULNERABLE_BOLA
            reason = (
                "Cross-tenant BOLA confirmed"
                if request.relationship == ActorRelationship.CROSS_TENANT
                else "Horizontal BOLA confirmed"
            )
        elif request.relationship == ActorRelationship.LOWER_ROLE:
            verdict = AuthorizationVerdict.VULNERABLE_BFLA
            reason = "Vertical BFLA confirmed against authorized control baseline"
        elif "sensitive_schema_fields_exposed" in evidence:
            verdict = AuthorizationVerdict.VULNERABLE_BOPLA
            reason = "BOPLA excessive property exposure confirmed"
        else:
            verdict = AuthorizationVerdict.VULNERABLE_BOLA
            reason = "Unauthorized access confirmed against policy and control baseline"

        return self._make_result(
            request,
            verdict=verdict,
            expected_policy=expected,
            reachability_state=ReachabilityState.REACHABLE,
            execution_outcome=ExecutionOutcome.ALLOWED,
            reason=reason,
            evidence=evidence,
            diagnostics={"status_code": obs.status_code},
        )

    def evaluate_batch(
        self,
        requests: Sequence[AuthorizationEvaluationRequest],
    ) -> BatchEvaluationResult:
        """Evaluate all candidates without stopping at the first finding."""
        if isinstance(requests, (str, bytes)) or not isinstance(requests, Iterable):
            raise AuthorizationEngineValidationError(
                "requests must be an iterable of AuthorizationEvaluationRequest"
            )
        results = tuple(self.evaluate(req) for req in requests)
        return BatchEvaluationResult(results=results)


# ---------------------------------------------------------------------------
# Privesc / Finding Adapter Helpers
# ---------------------------------------------------------------------------


def dedup_key_for_result(result: AuthorizationEvaluationResult) -> tuple[str, ...]:
    """Build a stable deduplication key aligned with Finding/privesc conventions."""
    if not isinstance(result, AuthorizationEvaluationResult):
        raise AuthorizationEngineValidationError(
            "result must be AuthorizationEvaluationResult"
        )
    check_type = _VERDICT_TO_PRIVESC_CHECK.get(result.verdict.value, ("privesc", "", "", 0.0))[0]
    return (
        result.request_url,
        result.operation_key,
        check_type,
        result.verdict.value,
        *result.composite_key,
        *result.secret_digests,
    )


def build_finding_payloads(
    results: Sequence[AuthorizationEvaluationResult],
) -> list[dict[str, Any]]:
    """Convert vulnerable AuthorizationEvaluationResults into exact Finding(**payload) dicts."""
    if isinstance(results, (str, bytes)) or not isinstance(results, Iterable):
        raise AuthorizationEngineValidationError(
            "results must be an iterable of AuthorizationEvaluationResult"
        )
    payloads: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, ...]] = set()
    for res in results:
        if not isinstance(res, AuthorizationEvaluationResult):
            raise AuthorizationEngineValidationError(
                "results items must be AuthorizationEvaluationResult"
            )
        if not res.is_vulnerable:
            continue
        dkey = dedup_key_for_result(res)
        if dkey in seen_keys:
            continue
        seen_keys.add(dkey)
        check_type, severity, cvss_vector, cvss_score = _VERDICT_TO_PRIVESC_CHECK[
            res.verdict.value
        ]
        composite_field_name = json.dumps(
            (res.operation_key, *res.composite_key, *res.secret_digests),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        payloads.append({
            "check_type": check_type,
            "severity": severity,
            "url": res.request_url,
            "field_name": composite_field_name,
            "payload": res.composite_key[6],  # target_resource_id
            "evidence": res.reason,
            "confidence": "confirmed",
            "evidence_type": res.verdict.value,
            "evidence_details": {
                "verdict": res.verdict.value,
                "composite_key": list(res.composite_key),
                "dedup_key": list(dkey),
                "evidence": copy.deepcopy(dict(res.evidence)),
                "diagnostics": copy.deepcopy(dict(res.diagnostics)),
            },
            "cvss_score_override": cvss_score,
            "cvss_vector_override": cvss_vector,
        })
    return payloads
