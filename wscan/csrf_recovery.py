"""CSRF Token Expiry Detector & Safe Bounded Refresh/Retry Recovery Engine.

Stdlib-only, pure deterministic state machine and bounded recovery coordinator
for handling rotating/one-time CSRF token expiry during security scanning.

Design invariants:
1. HTTP status codes (403, 419, 422) are hints only; bare status codes without
   corroborating signals are classified as ``unknown`` (never blindly
   ``csrf_stale``) and reported as ``inconclusive`` / ``untested``.
2. Authentication expiry (401, login redirect, login form) delegates to
   ``session_guard`` / ``auth_detect`` (``delegate_relogin``) and never loops
   CSRF token refresh.
3. Rate limiting (429 / Retry-After) is never treated as CSRF expiry.
4. State-changing probes with uncertain server-side execution
   (``server_applied_state == "unknown"``) are never auto-replayed unless
   ``mutation_policy == ALLOW_IDEMPOTENT_REPLAY`` AND verified
   ``IdempotencyEvidence`` is present.
5. Session, actor, and cookie-jar bindings are verified before request
   reconstruction and replay; mismatches fail closed.
6. Raw CSRF token values, cookies, and Authorization headers are never emitted
   in diagnostics, logs, or serialized outcomes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import math
import re
import threading
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import auth_detect
from . import session_guard
from .token_lifecycle import derive_token_ref_id, redact_token_value


# ── Exceptions ────────────────────────────────────────────────────────────


class CsrfRecoveryValidationError(ValueError):
    """Raised when configuration, budget, or evidence inputs fail validation."""


# ── Validation Helpers ────────────────────────────────────────────────────


_MAX_INT_BOUND = 10**9
_MAX_FLOAT_BOUND = 1e9


def _validate_non_negative_int(
    value: Any,
    name: str,
    *,
    max_value: int = _MAX_INT_BOUND,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CsrfRecoveryValidationError(
            f"{name} must be a non-negative int (not bool), got {type(value).__name__}"
        )
    if value < 0 or value > max_value:
        raise CsrfRecoveryValidationError(
            f"{name} must be between 0 and {max_value}, got {value}"
        )
    return value


def _validate_non_negative_float(
    value: Any,
    name: str,
    *,
    max_value: float = _MAX_FLOAT_BOUND,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CsrfRecoveryValidationError(
            f"{name} must be a finite non-negative number (not bool), got {type(value).__name__}"
        )
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise CsrfRecoveryValidationError(
            f"{name} overflows float range"
        ) from exc
    if math.isnan(numeric) or math.isinf(numeric):
        raise CsrfRecoveryValidationError(f"{name} must be finite, got {value!r}")
    if numeric < 0.0 or numeric > max_value:
        raise CsrfRecoveryValidationError(
            f"{name} must be between 0.0 and {max_value}, got {numeric}"
        )
    return numeric


def _validate_status_code(value: Any, name: str = "status_code") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise CsrfRecoveryValidationError(
            f"{name} must be an int in 100..599 or None (not bool), got {type(value).__name__}"
        )
    if value < 100 or value > 599:
        raise CsrfRecoveryValidationError(
            f"{name} must be in 100..599, got {value}"
        )
    return value


def _validate_str(value: Any, name: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise CsrfRecoveryValidationError(
            f"{name} must be str, got {type(value).__name__}"
        )
    if not allow_empty and not value.strip():
        raise CsrfRecoveryValidationError(f"{name} must be a non-empty string")
    return value


def _validate_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise CsrfRecoveryValidationError(
            f"{name} must be bool, got {type(value).__name__}"
        )
    return value


# ── Enums ─────────────────────────────────────────────────────────────────


class CsrfFailureCategory(str, Enum):
    """Enumerated response failure categories for CSRF expiry detection."""

    CSRF_STALE = "csrf_stale"
    CSRF_MISSING = "csrf_missing"
    AUTH_EXPIRED = "auth_expired"
    FORBIDDEN_POLICY = "forbidden_policy"
    RATE_LIMITED = "rate_limited"
    APP_VALIDATION_ERROR = "app_validation_error"
    UNKNOWN = "unknown"


class MutationPolicy(str, Enum):
    """Replay policy for state-changing probes."""

    READ_ONLY = "read_only"
    STRICT_NO_BLIND_REPLAY = "strict_no_blind_replay"
    ALLOW_IDEMPOTENT_REPLAY = "allow_idempotent_replay"


class CoverageStatus(str, Enum):
    """Coverage truthfulness status for probe reporting."""

    TESTED = "tested"
    UNTESTED = "untested"
    INCONCLUSIVE = "inconclusive"


class RecoveryAction(str, Enum):
    """Deterministic action decided or completed by the recovery engine."""

    RETRY_AFTER_REFRESH = "retry_after_refresh"
    DELEGATE_RELOGIN = "delegate_relogin"
    RESPECT_RATE_LIMIT = "respect_rate_limit"
    ABORT_RATE_LIMITED = "abort_rate_limited"
    DO_NOT_RETRY = "do_not_retry"
    BLOCKED_UNCERTAIN_SIDE_EFFECT = "blocked_uncertain_side_effect"
    BUDGET_EXHAUSTED = "budget_exhausted"
    BLOCKED_SESSION_MISMATCH = "blocked_session_mismatch"
    REFRESH_FAILED = "refresh_failed"
    TOKEN_UNCHANGED = "token_unchanged"
    RECOVERED = "recovered"
    REPLAY_FAILED = "replay_failed"


_VALID_SERVER_APPLIED_STATES = frozenset({"not_applied", "applied", "unknown"})
_VALID_TOKEN_CARRIERS = frozenset(
    {"header", "form_field", "json_field", "double_submit_cookie"}
)
_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


# ── Secret Redaction Helpers ──────────────────────────────────────────────


_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "xsrf-token",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
    }
)

_SENSITIVE_KEY_TOKENS = (
    "csrf",
    "xsrf",
    "cookie",
    "authorization",
    "token_value",
    "secret",
    "password",
)

_SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "token",
        "csrf",
        "csrf_token",
        "xsrf",
        "xsrf_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "session",
        "session_id",
        "access_token",
        "refresh_token",
        "sig",
        "signature",
    }
)

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_INLINE_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*:\s*)(?:bearer\s+\S+|token\s+\S+|basic\s+\S+|\S+)"
)
_INLINE_COOKIE_HEADER_RE = re.compile(
    r"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)"
)
_INLINE_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]+)")
_INLINE_API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{4,}|AIza[0-9A-Za-z_-]{4,})\b")


def _redact_url_secrets(url: str) -> str:
    """Redact userinfo and sensitive query parameters from a URL string."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[REDACTED_URL]"
    netloc = parts.netloc
    if "@" in netloc:
        _, hostpart = netloc.rsplit("@", 1)
        netloc = f"REDACTED@{hostpart}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        changed = False
        for k, v in pairs:
            if k.lower() in _SENSITIVE_QUERY_PARAMS:
                redacted_pairs.append((k, "[REDACTED]"))
                changed = True
            else:
                redacted_pairs.append((k, v))
        if changed:
            query = urlencode(redacted_pairs, doseq=True)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _sanitize_free_text(
    text: str,
    *,
    secrets: Sequence[str] = (),
) -> str:
    """Redact known secrets, inline auth/cookie/API-key patterns, and URL secrets."""
    out = text
    for secret in secrets:
        if isinstance(secret, str) and secret and secret in out:
            out = out.replace(secret, "[REDACTED]")
    out = _URL_IN_TEXT_RE.sub(lambda m: _redact_url_secrets(m.group(0)), out)
    out = _INLINE_AUTH_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _INLINE_COOKIE_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _INLINE_BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _INLINE_API_KEY_RE.sub("[REDACTED]", out)
    return out


def redact_headers_for_audit(
    headers: Mapping[str, str],
    *,
    extra_secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy of HTTP headers with all sensitive values redacted."""
    if not isinstance(headers, Mapping):
        raise CsrfRecoveryValidationError(
            f"headers must be a Mapping, got {type(headers).__name__}"
        )
    secret_list = [s for s in extra_secrets if isinstance(s, str) and s]
    out: dict[str, str] = {}
    for k, v in headers.items():
        key_str = str(k)
        val_str = str(v)
        low_key = key_str.lower()
        if low_key in _SENSITIVE_HEADER_NAMES or any(
            tok in low_key for tok in ("csrf", "xsrf", "cookie", "auth", "token", "secret")
        ):
            out[key_str] = "[REDACTED]"
            continue
        if low_key in ("location", "referer", "referrer"):
            val_str = _redact_url_secrets(val_str)
        out[key_str] = _sanitize_free_text(val_str, secrets=secret_list)
    return out


def sanitize_audit_payload(
    data: Any,
    *,
    secrets: Sequence[str] = (),
    _seen: set[int] | None = None,
) -> Any:
    """Recursively redact sensitive keys and raw secret substrings.

    Detects circular container references and raises
    ``CsrfRecoveryValidationError`` instead of overflowing the recursion stack.
    """
    secret_list = [s for s in secrets if isinstance(s, str) and s]
    seen = _seen if _seen is not None else set()

    if isinstance(data, Mapping):
        obj_id = id(data)
        if obj_id in seen:
            raise CsrfRecoveryValidationError(
                "circular reference detected in audit payload"
            )
        seen.add(obj_id)
        try:
            sanitized: dict[str, Any] = {}
            for k, v in data.items():
                key_str = str(k)
                low_key = key_str.lower()
                if low_key in _SENSITIVE_HEADER_NAMES or any(
                    tok in low_key for tok in _SENSITIVE_KEY_TOKENS
                ):
                    if low_key.endswith("_ref") or low_key.endswith("_ref_id"):
                        sanitized[key_str] = sanitize_audit_payload(
                            v, secrets=secret_list, _seen=seen
                        )
                    else:
                        sanitized[key_str] = "[REDACTED]"
                else:
                    sanitized[key_str] = sanitize_audit_payload(
                        v, secrets=secret_list, _seen=seen
                    )
            return sanitized
        finally:
            seen.discard(obj_id)

    if isinstance(data, (list, tuple)):
        obj_id = id(data)
        if obj_id in seen:
            raise CsrfRecoveryValidationError(
                "circular reference detected in audit payload"
            )
        seen.add(obj_id)
        try:
            return [
                sanitize_audit_payload(item, secrets=secret_list, _seen=seen)
                for item in data
            ]
        finally:
            seen.discard(obj_id)

    if isinstance(data, str):
        return _sanitize_free_text(data, secrets=secret_list)
    return data


# ── Signal Patterns ───────────────────────────────────────────────────────


_RATE_LIMIT_BODY_MARKERS = (
    "too many requests",
    "rate limit exceeded",
    "rate-limit exceeded",
    "ratelimit exceeded",
    "throttled",
    "slow down",
    "quota exceeded",
)

_CSRF_MISSING_MARKERS = (
    "csrf token missing",
    "missing csrf",
    "missing_csrf",
    "csrf_missing",
    "xsrf token missing",
    "missing xsrf",
    "csrf header missing",
    "csrf cookie not set",
    "csrf token not provided",
    "no csrf token",
    "missing authenticity token",
)

_CSRF_STALE_MARKERS = (
    "csrf token mismatch",
    "csrf mismatch",
    "csrf_mismatch",
    "csrf_stale",
    "csrf_expired",
    "csrf_invalid",
    "invalid csrf",
    "invalid_csrf",
    "expired csrf",
    "stale csrf",
    "csrf verification failed",
    "csrf check failed",
    "csrf validation failed",
    "xsrf token mismatch",
    "invalid xsrf",
    "bad csrf",
    "invalid authenticity token",
    "can't verify csrf token authenticity",
    "request forgery",
    "anti-forgery token",
    "antiforgery token",
    "token has expired",
)

_AUTH_EXPIRED_MARKERS = (
    "session expired",
    "session_expired",
    "authentication required",
    "unauthenticated",
    "please log in",
    "please sign in",
    "login required",
    "jwt expired",
    "bearer token expired",
    "invalid access token",
)

_FORBIDDEN_POLICY_MARKERS = (
    "insufficient permissions",
    "insufficient_permissions",
    "forbidden_policy",
    "rbac_denied",
    "access denied",
    "permission denied",
    "not authorized to perform",
    "role required",
    "admin only",
    "forbidden by policy",
    "blocked by waf",
    "firewall blocked",
)

_APP_VALIDATION_MARKERS = (
    "validation error",
    "validation_error",
    "validation_failed",
    "schema_error",
    "invalid input",
    "field required",
    "must be a valid",
    "invalid parameter",
    "constraint violation",
)

_CSRF_ERROR_HEADER_NAMES = frozenset(
    {
        "x-csrf-error",
        "x-xsrf-error",
        "x-csrf-status",
        "x-csrf-failure",
    }
)


def _parse_retry_after_seconds(headers_lower: Mapping[str, str]) -> float | None:
    raw = headers_lower.get("retry-after", "").strip()
    if not raw:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        val = float(raw)
        if math.isfinite(val) and val >= 0.0:
            return val
    return None


# ── Typed Contracts ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class ResponseEvidence:
    """Observed HTTP/DOM evidence used to classify a probe failure."""

    status_code: int | None
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str = ""
    final_url: str = ""
    login_url: str = ""
    logged_in_marker: str = ""
    json_error_code: str = ""
    dom_signal: str = ""
    sent_token_ref: str = ""
    fresh_baseline_token_ref: str = ""
    known_rotating_token: bool = False
    token_was_omitted: bool = False
    redirect_location: str = ""

    def __post_init__(self) -> None:
        _validate_status_code(self.status_code, "status_code")
        if not isinstance(self.headers, Mapping):
            raise CsrfRecoveryValidationError("headers must be a Mapping")
        _validate_str(self.body, "body")
        _validate_str(self.final_url, "final_url")
        _validate_str(self.login_url, "login_url")
        _validate_str(self.logged_in_marker, "logged_in_marker")
        _validate_str(self.json_error_code, "json_error_code")
        _validate_str(self.dom_signal, "dom_signal")
        _validate_str(self.sent_token_ref, "sent_token_ref")
        _validate_str(self.fresh_baseline_token_ref, "fresh_baseline_token_ref")
        _validate_bool(self.known_rotating_token, "known_rotating_token")
        _validate_bool(self.token_was_omitted, "token_was_omitted")
        _validate_str(self.redirect_location, "redirect_location")


@dataclass(frozen=True)
class FailureClassification:
    """Deterministic classification result for a probe failure."""

    category: CsrfFailureCategory
    reasons: tuple[str, ...]
    corroborated: bool
    retry_after_seconds: float | None = None
    coverage_status: CoverageStatus = CoverageStatus.INCONCLUSIVE

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "reasons": list(self.reasons),
            "corroborated": self.corroborated,
            "retry_after_seconds": self.retry_after_seconds,
            "coverage_status": self.coverage_status.value,
        }


@dataclass(frozen=True)
class IdempotencyEvidence:
    """Explicit idempotency proof required before replaying uncertain mutations."""

    is_idempotent: bool = False
    idempotency_key: str = ""
    evidence_source: str = ""

    def __post_init__(self) -> None:
        _validate_bool(self.is_idempotent, "is_idempotent")
        _validate_str(self.idempotency_key, "idempotency_key")
        _validate_str(self.evidence_source, "evidence_source")

    @property
    def is_verified(self) -> bool:
        return bool(
            self.is_idempotent
            and self.idempotency_key.strip()
            and self.evidence_source.strip()
        )


@dataclass(frozen=True)
class RetryPolicyConfig:
    """Strict, validated configuration for bounded CSRF refresh and retry."""

    max_retries_per_probe: int = 1
    total_retry_budget: int = 10
    backoff_seconds: float = 0.25
    max_backoff_seconds: float = 10.0
    max_retry_after_seconds: float = 30.0
    mutation_policy: MutationPolicy = MutationPolicy.STRICT_NO_BLIND_REPLAY

    def __post_init__(self) -> None:
        _validate_non_negative_int(self.max_retries_per_probe, "max_retries_per_probe")
        _validate_non_negative_int(self.total_retry_budget, "total_retry_budget")
        _validate_non_negative_float(self.backoff_seconds, "backoff_seconds")
        _validate_non_negative_float(self.max_backoff_seconds, "max_backoff_seconds")
        _validate_non_negative_float(
            self.max_retry_after_seconds, "max_retry_after_seconds"
        )
        if not isinstance(self.mutation_policy, MutationPolicy):
            raise CsrfRecoveryValidationError(
                f"mutation_policy must be MutationPolicy, got {type(self.mutation_policy).__name__}"
            )


class RetryBudget:
    """Thread-safe shared bounded retry budget across probes in a scan session."""

    def __init__(self, total_retry_budget: int) -> None:
        self._total_retry_budget = _validate_non_negative_int(
            total_retry_budget, "total_retry_budget"
        )
        self._lock = threading.Lock()
        self._consumed = 0
        self._probe_counts: dict[str, int] = {}

    @property
    def total_retry_budget(self) -> int:
        return self._total_retry_budget

    @property
    def consumed(self) -> int:
        with self._lock:
            return self._consumed

    @property
    def remaining_total(self) -> int:
        with self._lock:
            return max(0, self._total_retry_budget - self._consumed)

    def probe_attempts(self, probe_id: str) -> int:
        _validate_str(probe_id, "probe_id", allow_empty=False)
        with self._lock:
            return self._probe_counts.get(probe_id, 0)

    def _can_retry_unlocked(
        self, probe_id: str, max_retries_per_probe: int
    ) -> tuple[bool, str]:
        if self._consumed >= self._total_retry_budget:
            return False, "total_retry_budget_exhausted"
        if self._probe_counts.get(probe_id, 0) >= max_retries_per_probe:
            return False, "per_probe_retry_limit_reached"
        return True, "budget_available"

    def can_retry(self, probe_id: str, max_retries_per_probe: int) -> tuple[bool, str]:
        _validate_str(probe_id, "probe_id", allow_empty=False)
        _validate_non_negative_int(max_retries_per_probe, "max_retries_per_probe")
        with self._lock:
            return self._can_retry_unlocked(probe_id, max_retries_per_probe)

    def consume(self, probe_id: str, max_retries_per_probe: int) -> tuple[bool, str]:
        _validate_str(probe_id, "probe_id", allow_empty=False)
        _validate_non_negative_int(max_retries_per_probe, "max_retries_per_probe")
        with self._lock:
            ok, reason = self._can_retry_unlocked(probe_id, max_retries_per_probe)
            if not ok:
                return False, reason
            self._consumed += 1
            self._probe_counts[probe_id] = self._probe_counts.get(probe_id, 0) + 1
            return True, "budget_consumed"


@dataclass(frozen=True)
class RetryEligibilityDecision:
    """Result of evaluating whether a failed probe may refresh and retry."""

    eligible: bool
    action: RecoveryAction
    reason: str
    coverage_status: CoverageStatus
    category: CsrfFailureCategory
    wait_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible": self.eligible,
            "action": self.action.value,
            "reason": self.reason,
            "coverage_status": self.coverage_status.value,
            "category": self.category.value,
            "wait_seconds": self.wait_seconds,
        }


@dataclass(frozen=True)
class SessionTokenBinding:
    """Strict binding between session, actor, cookie jar, and token source."""

    session_id: str
    actor_id: str
    cookie_jar_digest: str
    token_source: str
    cookie_domain: str = ""

    def __post_init__(self) -> None:
        _validate_str(self.session_id, "session_id", allow_empty=False)
        _validate_str(self.actor_id, "actor_id", allow_empty=False)
        _validate_str(self.cookie_jar_digest, "cookie_jar_digest", allow_empty=False)
        _validate_str(self.token_source, "token_source", allow_empty=False)
        _validate_str(self.cookie_domain, "cookie_domain")

    def matches(self, other: SessionTokenBinding) -> tuple[bool, str]:
        if not isinstance(other, SessionTokenBinding):
            return False, "invalid_binding_type"
        if self.session_id != other.session_id:
            return False, "session_id_mismatch"
        if self.actor_id != other.actor_id:
            return False, "actor_id_mismatch"
        if self.cookie_jar_digest != other.cookie_jar_digest:
            return False, "cookie_jar_digest_mismatch"
        if (
            self.cookie_domain
            and other.cookie_domain
            and self.cookie_domain.lower() != other.cookie_domain.lower()
        ):
            return False, "cookie_domain_mismatch"
        return True, "binding_verified"

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "actor_id": self.actor_id,
            "cookie_jar_digest": self.cookie_jar_digest,
            "token_source": self.token_source,
            "cookie_domain": self.cookie_domain,
        }


@dataclass(frozen=True)
class ProbeRequest:
    """Immutable probe request descriptor for safe token reconstruction."""

    probe_id: str
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    form_fields: Mapping[str, str] = field(default_factory=dict)
    json_body: Mapping[str, Any] | None = None
    cookies: Mapping[str, str] = field(default_factory=dict)
    token_carrier: str = "header"
    token_name: str = "X-CSRF-Token"
    cookie_token_name: str = ""
    is_state_changing: bool | None = None
    server_applied_state: str = "not_applied"
    idempotency_evidence: IdempotencyEvidence | None = None

    def __post_init__(self) -> None:
        _validate_str(self.probe_id, "probe_id", allow_empty=False)
        _validate_str(self.method, "method", allow_empty=False)
        _validate_str(self.url, "url", allow_empty=False)
        if not isinstance(self.headers, Mapping):
            raise CsrfRecoveryValidationError(
                f"headers must be a Mapping, got {type(self.headers).__name__}"
            )
        if not isinstance(self.form_fields, Mapping):
            raise CsrfRecoveryValidationError(
                f"form_fields must be a Mapping, got {type(self.form_fields).__name__}"
            )
        if self.json_body is not None and not isinstance(self.json_body, Mapping):
            raise CsrfRecoveryValidationError(
                f"json_body must be a Mapping or None, got {type(self.json_body).__name__}"
            )
        if not isinstance(self.cookies, Mapping):
            raise CsrfRecoveryValidationError(
                f"cookies must be a Mapping, got {type(self.cookies).__name__}"
            )
        if self.token_carrier not in _VALID_TOKEN_CARRIERS:
            raise CsrfRecoveryValidationError(
                f"token_carrier must be one of {sorted(_VALID_TOKEN_CARRIERS)}, got {self.token_carrier!r}"
            )
        _validate_str(self.token_name, "token_name", allow_empty=False)
        _validate_str(self.cookie_token_name, "cookie_token_name")
        if self.is_state_changing is not None:
            _validate_bool(self.is_state_changing, "is_state_changing")
        if self.server_applied_state not in _VALID_SERVER_APPLIED_STATES:
            raise CsrfRecoveryValidationError(
                f"server_applied_state must be one of {sorted(_VALID_SERVER_APPLIED_STATES)}, "
                f"got {self.server_applied_state!r}"
            )
        if self.idempotency_evidence is not None and not isinstance(
            self.idempotency_evidence, IdempotencyEvidence
        ):
            raise CsrfRecoveryValidationError(
                "idempotency_evidence must be IdempotencyEvidence or None"
            )

    @property
    def effective_is_state_changing(self) -> bool:
        if self.is_state_changing is not None:
            return self.is_state_changing
        return self.method.upper() not in _SAFE_HTTP_METHODS


@dataclass(frozen=True)
class RefreshedToken:
    """In-memory refreshed token paired with its verified session binding.

    ``token_value`` is intentionally excluded from ``__repr__`` and audit dicts.
    """

    token_value: str = field(repr=False)
    binding: SessionTokenBinding

    def __post_init__(self) -> None:
        _validate_str(self.token_value, "token_value", allow_empty=False)
        if not isinstance(self.binding, SessionTokenBinding):
            raise CsrfRecoveryValidationError("binding must be SessionTokenBinding")

    @property
    def token_ref_id(self) -> str:
        return derive_token_ref_id(self.token_value)

    @property
    def redacted_value(self) -> str:
        return redact_token_value(self.token_value)


@dataclass(frozen=True)
class ReplayResult:
    """Result returned by an injected replay transport callable."""

    succeeded: bool
    status_code: int | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    reason: str = ""

    def __post_init__(self) -> None:
        _validate_bool(self.succeeded, "succeeded")
        _validate_status_code(self.status_code, "status_code")
        if not isinstance(self.headers, Mapping):
            raise CsrfRecoveryValidationError(
                f"headers must be a Mapping, got {type(self.headers).__name__}"
            )
        _validate_str(self.reason, "reason")


@dataclass(frozen=True)
class RecoveryOutcome:
    """Structured, secret-redacted outcome of a CSRF recovery attempt."""

    probe_id: str
    recovered: bool
    action: RecoveryAction
    category: CsrfFailureCategory
    coverage_status: CoverageStatus
    attempts_used: int
    reason: str
    wait_seconds: float = 0.0
    old_token_ref: str = ""
    new_token_ref: str = ""
    replay_status_code: int | None = None
    diagnostics: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": _sanitize_free_text(self.probe_id),
            "recovered": self.recovered,
            "action": self.action.value,
            "category": self.category.value,
            "coverage_status": self.coverage_status.value,
            "attempts_used": self.attempts_used,
            "reason": _sanitize_free_text(self.reason),
            "wait_seconds": self.wait_seconds,
            "old_token_ref": self.old_token_ref,
            "new_token_ref": self.new_token_ref,
            "replay_status_code": self.replay_status_code,
            "diagnostics": sanitize_audit_payload(dict(self.diagnostics)),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), allow_nan=False, sort_keys=True)


# ── 1. Response Failure Classification ────────────────────────────────────


def classify_token_failure(evidence: ResponseEvidence) -> FailureClassification:
    """Classify a failed probe response deterministically.

    HTTP status codes (403, 419, 422) are treated as hints only. Without
    corroborating evidence (body/JSON error code, CSRF header, DOM signal,
    fresh-baseline token diff, or known rotating token lifecycle), the
    response is classified as ``unknown`` with ``coverage_status=INCONCLUSIVE``.
    """
    if not isinstance(evidence, ResponseEvidence):
        raise CsrfRecoveryValidationError(
            f"evidence must be ResponseEvidence, got {type(evidence).__name__}"
        )

    status = evidence.status_code
    headers_lower = {str(k).lower(): str(v) for k, v in evidence.headers.items()}
    body_lower = evidence.body.lower()
    json_code_lower = evidence.json_error_code.lower()
    dom_lower = evidence.dom_signal.lower()
    combined_text = " ".join(
        part for part in (body_lower, json_code_lower, dom_lower) if part
    )

    # 1. Rate limiting (never treated as CSRF expiry)
    retry_after = _parse_retry_after_seconds(headers_lower)
    rate_limit_header = (
        headers_lower.get("x-ratelimit-remaining", "").strip() == "0"
        or headers_lower.get("ratelimit-remaining", "").strip() == "0"
    )
    rate_limit_body = any(m in combined_text for m in _RATE_LIMIT_BODY_MARKERS)
    if status == 429 or rate_limit_header or (retry_after is not None and rate_limit_body):
        reasons = []
        if status == 429:
            reasons.append("http_429")
        if retry_after is not None:
            reasons.append("retry_after_header")
        if rate_limit_header:
            reasons.append("ratelimit_remaining_zero")
        if rate_limit_body:
            reasons.append("rate_limit_body_signal")
        return FailureClassification(
            category=CsrfFailureCategory.RATE_LIMITED,
            reasons=tuple(reasons),
            corroborated=True,
            retry_after_seconds=retry_after,
            coverage_status=CoverageStatus.UNTESTED,
        )

    # 2. Authentication / session expiry (delegates to session_guard / auth_detect)
    logged_out = session_guard.looks_logged_out(
        status=status,
        final_url=evidence.final_url,
        body=evidence.body,
        login_url=evidence.login_url,
        logged_in_marker=evidence.logged_in_marker,
    )
    redirect_to_login = bool(
        evidence.redirect_location
        and (
            auth_detect.on_login_page(evidence.redirect_location, evidence.login_url)
            or auth_detect.url_looks_like_login(evidence.redirect_location)
        )
    )
    auth_body_signal = any(m in combined_text for m in _AUTH_EXPIRED_MARKERS)
    if logged_out or redirect_to_login or (status in (401, 403, 419) and auth_body_signal):
        reasons = []
        if status == 401:
            reasons.append("http_401")
        if logged_out and status != 401:
            reasons.append("session_guard_logged_out")
        if redirect_to_login:
            reasons.append("redirect_to_login")
        if auth_body_signal:
            reasons.append("auth_expired_body_signal")
        return FailureClassification(
            category=CsrfFailureCategory.AUTH_EXPIRED,
            reasons=tuple(reasons),
            corroborated=True,
            coverage_status=CoverageStatus.UNTESTED,
        )

    # 3. Corroborated CSRF missing
    csrf_header_signal = any(h in headers_lower for h in _CSRF_ERROR_HEADER_NAMES)
    csrf_missing_text = any(m in combined_text for m in _CSRF_MISSING_MARKERS)
    if csrf_missing_text or (
        evidence.token_was_omitted
        and status in (400, 403, 419, 422)
        and ("csrf" in combined_text or "xsrf" in combined_text or csrf_header_signal)
    ):
        reasons = []
        if csrf_missing_text:
            reasons.append("csrf_missing_signal")
        if evidence.token_was_omitted:
            reasons.append("token_was_omitted")
        if csrf_header_signal:
            reasons.append("csrf_error_header")
        return FailureClassification(
            category=CsrfFailureCategory.CSRF_MISSING,
            reasons=tuple(reasons),
            corroborated=True,
            coverage_status=CoverageStatus.UNTESTED,
        )

    # 4. Corroborated CSRF stale / rotating token expiry
    csrf_stale_text = any(m in combined_text for m in _CSRF_STALE_MARKERS)
    fresh_token_diff = bool(
        evidence.sent_token_ref
        and evidence.fresh_baseline_token_ref
        and evidence.sent_token_ref != evidence.fresh_baseline_token_ref
        and status in (400, 403, 419, 422)
    )
    rotating_hint = bool(
        evidence.known_rotating_token
        and evidence.sent_token_ref
        and status in (403, 419)
    )
    page_expired_419 = bool(
        status == 419
        and ("page expired" in combined_text or "csrf" in combined_text)
    )
    if csrf_stale_text or csrf_header_signal or fresh_token_diff or rotating_hint or page_expired_419:
        reasons = []
        if csrf_stale_text:
            reasons.append("csrf_stale_signal")
        if csrf_header_signal:
            reasons.append("csrf_error_header")
        if fresh_token_diff:
            reasons.append("fresh_baseline_token_diff")
        if rotating_hint:
            reasons.append("known_rotating_token")
        if page_expired_419:
            reasons.append("http_419_page_expired_signal")
        return FailureClassification(
            category=CsrfFailureCategory.CSRF_STALE,
            reasons=tuple(reasons),
            corroborated=True,
            coverage_status=CoverageStatus.UNTESTED,
        )

    # 5. Forbidden policy (RBAC / WAF authorization denial)
    if any(m in combined_text for m in _FORBIDDEN_POLICY_MARKERS):
        return FailureClassification(
            category=CsrfFailureCategory.FORBIDDEN_POLICY,
            reasons=("forbidden_policy_signal",),
            corroborated=True,
            coverage_status=CoverageStatus.INCONCLUSIVE,
        )

    # 6. Application / schema validation error
    if status in (400, 422) and any(m in combined_text for m in _APP_VALIDATION_MARKERS):
        return FailureClassification(
            category=CsrfFailureCategory.APP_VALIDATION_ERROR,
            reasons=("app_validation_signal",),
            corroborated=True,
            coverage_status=CoverageStatus.INCONCLUSIVE,
        )

    # 7. Ambiguous / bare status code -> unknown (fail-closed)
    return FailureClassification(
        category=CsrfFailureCategory.UNKNOWN,
        reasons=(f"uncorroborated_status_{status}" if status is not None else "no_corroborating_signal",),
        corroborated=False,
        coverage_status=CoverageStatus.INCONCLUSIVE,
    )


# ── 2. State-Changing Replay Safety Guard ─────────────────────────────────


def evaluate_retry_eligibility(
    *,
    classification: FailureClassification,
    request: ProbeRequest,
    config: RetryPolicyConfig,
    budget: RetryBudget,
) -> RetryEligibilityDecision:
    """Evaluate whether a classified probe failure may refresh and retry."""
    if not isinstance(classification, FailureClassification):
        raise CsrfRecoveryValidationError("classification must be FailureClassification")
    if not isinstance(request, ProbeRequest):
        raise CsrfRecoveryValidationError("request must be ProbeRequest")
    if not isinstance(config, RetryPolicyConfig):
        raise CsrfRecoveryValidationError("config must be RetryPolicyConfig")
    if not isinstance(budget, RetryBudget):
        raise CsrfRecoveryValidationError("budget must be RetryBudget")

    cat = classification.category

    if cat == CsrfFailureCategory.AUTH_EXPIRED:
        return RetryEligibilityDecision(
            eligible=False,
            action=RecoveryAction.DELEGATE_RELOGIN,
            reason="auth_expired_delegate_to_session_guard",
            coverage_status=CoverageStatus.UNTESTED,
            category=cat,
        )

    if cat == CsrfFailureCategory.RATE_LIMITED:
        ra = classification.retry_after_seconds
        if ra is not None and ra > config.max_retry_after_seconds:
            return RetryEligibilityDecision(
                eligible=False,
                action=RecoveryAction.ABORT_RATE_LIMITED,
                reason="retry_after_exceeds_max_bound",
                coverage_status=CoverageStatus.UNTESTED,
                category=cat,
                wait_seconds=ra,
            )
        return RetryEligibilityDecision(
            eligible=False,
            action=RecoveryAction.RESPECT_RATE_LIMIT,
            reason="rate_limited_do_not_refresh_csrf",
            coverage_status=CoverageStatus.UNTESTED,
            category=cat,
            wait_seconds=ra if ra is not None else 0.0,
        )

    if cat in (
        CsrfFailureCategory.FORBIDDEN_POLICY,
        CsrfFailureCategory.APP_VALIDATION_ERROR,
        CsrfFailureCategory.UNKNOWN,
    ):
        return RetryEligibilityDecision(
            eligible=False,
            action=RecoveryAction.DO_NOT_RETRY,
            reason=f"non_csrf_or_ambiguous_category:{cat.value}",
            coverage_status=CoverageStatus.INCONCLUSIVE,
            category=cat,
        )

    # Only CSRF_STALE and CSRF_MISSING reach this point.
    # State-changing replay safety guard:
    if request.effective_is_state_changing and request.server_applied_state == "unknown":
        idempotent_ok = (
            config.mutation_policy == MutationPolicy.ALLOW_IDEMPOTENT_REPLAY
            and request.idempotency_evidence is not None
            and request.idempotency_evidence.is_verified
        )
        if not idempotent_ok:
            return RetryEligibilityDecision(
                eligible=False,
                action=RecoveryAction.BLOCKED_UNCERTAIN_SIDE_EFFECT,
                reason="state_changing_uncertain_side_effect_blocked",
                coverage_status=CoverageStatus.INCONCLUSIVE,
                category=cat,
            )

    if request.effective_is_state_changing and config.mutation_policy == MutationPolicy.READ_ONLY:
        return RetryEligibilityDecision(
            eligible=False,
            action=RecoveryAction.BLOCKED_UNCERTAIN_SIDE_EFFECT,
            reason="read_only_policy_blocks_state_changing_replay",
            coverage_status=CoverageStatus.INCONCLUSIVE,
            category=cat,
        )

    # Check per-probe and shared total retry budgets
    can_retry, budget_reason = budget.can_retry(
        request.probe_id, config.max_retries_per_probe
    )
    if not can_retry:
        return RetryEligibilityDecision(
            eligible=False,
            action=RecoveryAction.BUDGET_EXHAUSTED,
            reason=budget_reason,
            coverage_status=CoverageStatus.UNTESTED,
            category=cat,
        )

    attempt_index = budget.probe_attempts(request.probe_id)
    wait = min(config.max_backoff_seconds, config.backoff_seconds * (2**attempt_index))
    return RetryEligibilityDecision(
        eligible=True,
        action=RecoveryAction.RETRY_AFTER_REFRESH,
        reason="csrf_refresh_and_bounded_retry_permitted",
        coverage_status=CoverageStatus.UNTESTED,
        category=cat,
        wait_seconds=wait,
    )


# ── 3. Request Reconstruction & Safe Refresh Coordinator ──────────────────


def reconstruct_request_with_token(
    request: ProbeRequest,
    new_token_value: str,
) -> ProbeRequest:
    """Return a new ProbeRequest with the refreshed CSRF token injected.

    All non-token headers, form fields, JSON fields, and cookies are preserved.
    """
    if not isinstance(request, ProbeRequest):
        raise CsrfRecoveryValidationError(
            f"request must be ProbeRequest, got {type(request).__name__}"
        )
    _validate_str(new_token_value, "new_token_value", allow_empty=False)
    headers = dict(request.headers)
    form_fields = dict(request.form_fields)
    json_body = dict(request.json_body) if request.json_body is not None else None
    cookies = dict(request.cookies)

    if request.token_carrier == "header":
        headers[request.token_name] = new_token_value
    elif request.token_carrier == "form_field":
        form_fields[request.token_name] = new_token_value
    elif request.token_carrier == "json_field":
        if json_body is None:
            json_body = {}
        json_body[request.token_name] = new_token_value
    elif request.token_carrier == "double_submit_cookie":
        cookie_key = request.cookie_token_name or request.token_name
        cookies[cookie_key] = new_token_value
        headers[request.token_name] = new_token_value

    return ProbeRequest(
        probe_id=request.probe_id,
        method=request.method,
        url=request.url,
        headers=headers,
        form_fields=form_fields,
        json_body=json_body,
        cookies=cookies,
        token_carrier=request.token_carrier,
        token_name=request.token_name,
        cookie_token_name=request.cookie_token_name,
        is_state_changing=request.is_state_changing,
        server_applied_state=request.server_applied_state,
        idempotency_evidence=request.idempotency_evidence,
    )


def _collect_request_secrets(
    request: ProbeRequest,
    old_token_value: str = "",
) -> list[str]:
    """Collect known secret values from old_token_value and request token carriers."""
    secrets: list[str] = []
    if old_token_value:
        secrets.append(old_token_value)
    for v in request.cookies.values():
        if isinstance(v, str) and v:
            secrets.append(v)

    target_names = {request.token_name.lower()}
    if request.cookie_token_name:
        target_names.add(request.cookie_token_name.lower())

    for mapping in (request.headers, request.form_fields, request.json_body or {}):
        for k, v in mapping.items():
            if not isinstance(v, str) or not v:
                continue
            low_k = str(k).lower()
            if low_k in target_names or "csrf" in low_k or "xsrf" in low_k:
                secrets.append(v)
    return secrets


class CsrfRecoveryCoordinator:
    """Bounded CSRF token refresh and replay coordinator."""

    def __init__(
        self,
        config: RetryPolicyConfig | None = None,
        *,
        budget: RetryBudget | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config if config is not None else RetryPolicyConfig()
        self.budget = (
            budget
            if budget is not None
            else RetryBudget(self.config.total_retry_budget)
        )
        self._sleep_fn = sleep_fn

    def recover_and_retry(
        self,
        *,
        request: ProbeRequest,
        evidence: ResponseEvidence,
        expected_binding: SessionTokenBinding,
        refresh_fn: Callable[[ProbeRequest, SessionTokenBinding], RefreshedToken | None],
        replay_fn: Callable[[ProbeRequest], ReplayResult],
        old_token_value: str = "",
    ) -> RecoveryOutcome:
        """Classify failure, enforce safety/budget/binding guards, refresh, and replay."""
        if not isinstance(request, ProbeRequest):
            raise CsrfRecoveryValidationError(
                f"request must be ProbeRequest, got {type(request).__name__}"
            )
        if not isinstance(evidence, ResponseEvidence):
            raise CsrfRecoveryValidationError(
                f"evidence must be ResponseEvidence, got {type(evidence).__name__}"
            )
        if not isinstance(expected_binding, SessionTokenBinding):
            raise CsrfRecoveryValidationError(
                "expected_binding must be SessionTokenBinding"
            )
        if not callable(refresh_fn):
            raise CsrfRecoveryValidationError("refresh_fn must be callable")
        if not callable(replay_fn):
            raise CsrfRecoveryValidationError("replay_fn must be callable")
        _validate_str(old_token_value, "old_token_value")

        old_ref = (
            evidence.sent_token_ref
            or (derive_token_ref_id(old_token_value) if old_token_value else "")
        )
        secrets_to_redact = _collect_request_secrets(request, old_token_value)

        def _safe_probe_id() -> str:
            return _sanitize_free_text(request.probe_id, secrets=secrets_to_redact)

        def _safe_reason(text: str) -> str:
            return _sanitize_free_text(text, secrets=secrets_to_redact)

        classification = classify_token_failure(evidence)
        decision = evaluate_retry_eligibility(
            classification=classification,
            request=request,
            config=self.config,
            budget=self.budget,
        )

        base_diag = {
            "classification": classification.to_dict(),
            "request_headers": redact_headers_for_audit(
                request.headers, extra_secrets=secrets_to_redact
            ),
            "response_headers": redact_headers_for_audit(
                evidence.headers, extra_secrets=secrets_to_redact
            ),
            "binding": expected_binding.to_dict(),
        }

        if not decision.eligible:
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=decision.action,
                category=classification.category,
                coverage_status=decision.coverage_status,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason=_safe_reason(decision.reason),
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        consumed, consume_reason = self.budget.consume(
            request.probe_id, self.config.max_retries_per_probe
        )
        if not consumed:
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=RecoveryAction.BUDGET_EXHAUSTED,
                category=classification.category,
                coverage_status=CoverageStatus.UNTESTED,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason=_safe_reason(consume_reason),
                old_token_ref=old_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        if decision.wait_seconds > 0.0 and self._sleep_fn is not None:
            self._sleep_fn(decision.wait_seconds)

        try:
            refreshed = refresh_fn(request, expected_binding)
        except Exception as exc:
            base_diag["refresh_error"] = type(exc).__name__
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=RecoveryAction.REFRESH_FAILED,
                category=classification.category,
                coverage_status=CoverageStatus.UNTESTED,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason=_safe_reason(f"refresh_exception:{type(exc).__name__}"),
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        if refreshed is None or not isinstance(refreshed, RefreshedToken):
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=RecoveryAction.REFRESH_FAILED,
                category=classification.category,
                coverage_status=CoverageStatus.UNTESTED,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason="refresh_returned_no_token",
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        secrets_to_redact.append(refreshed.token_value)
        new_ref = refreshed.token_ref_id

        binding_ok, binding_reason = expected_binding.matches(refreshed.binding)
        if not binding_ok:
            base_diag["refreshed_binding"] = refreshed.binding.to_dict()
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=RecoveryAction.BLOCKED_SESSION_MISMATCH,
                category=classification.category,
                coverage_status=CoverageStatus.INCONCLUSIVE,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason=_safe_reason(binding_reason),
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                new_token_ref=new_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        if old_ref and new_ref == old_ref:
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=False,
                action=RecoveryAction.TOKEN_UNCHANGED,
                category=classification.category,
                coverage_status=CoverageStatus.UNTESTED,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason="refreshed_token_identical_to_stale_token",
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                new_token_ref=new_ref,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        reconstructed = reconstruct_request_with_token(request, refreshed.token_value)
        replay_result = replay_fn(reconstructed)
        if not isinstance(replay_result, ReplayResult):
            raise CsrfRecoveryValidationError("replay_fn must return ReplayResult")

        base_diag["replay_headers"] = redact_headers_for_audit(
            replay_result.headers, extra_secrets=secrets_to_redact
        )
        if replay_result.succeeded:
            return RecoveryOutcome(
                probe_id=_safe_probe_id(),
                recovered=True,
                action=RecoveryAction.RECOVERED,
                category=classification.category,
                coverage_status=CoverageStatus.TESTED,
                attempts_used=self.budget.probe_attempts(request.probe_id),
                reason="csrf_refresh_and_replay_succeeded",
                wait_seconds=decision.wait_seconds,
                old_token_ref=old_ref,
                new_token_ref=new_ref,
                replay_status_code=replay_result.status_code,
                diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
            )

        sanitized_replay_reason = _safe_reason(
            replay_result.reason or "replay_rejected_after_refresh"
        )
        return RecoveryOutcome(
            probe_id=_safe_probe_id(),
            recovered=False,
            action=RecoveryAction.REPLAY_FAILED,
            category=classification.category,
            coverage_status=CoverageStatus.INCONCLUSIVE,
            attempts_used=self.budget.probe_attempts(request.probe_id),
            reason=sanitized_replay_reason,
            wait_seconds=decision.wait_seconds,
            old_token_ref=old_ref,
            new_token_ref=new_ref,
            replay_status_code=replay_result.status_code,
            diagnostics=sanitize_audit_payload(base_diag, secrets=secrets_to_redact),
        )
