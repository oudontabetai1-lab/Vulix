"""Common fail-closed runtime destination boundary.

This module is deliberately transport agnostic.  It evaluates synthetic
destinations before Browser, httpx, WebSocket, form, redirect, or Agent
actions are dispatched.  The existing ``runtime_scope_guard`` remains the
compatibility adapter for callers that only need ``ScopePolicy``.
"""
from __future__ import annotations

import dataclasses
import posixpath
import re
import uuid
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from .runtime_scope_guard import ScopePolicy

_SUPPORTED_SCHEMES = {"http", "https", "ws", "wss"}
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_AUTH_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
}
_SECRET_QUERY = re.compile(
    r"(?i)([?&](?:token|access_token|api[_-]?key|secret|password|passwd|authorization|cookie)"
    r"=)[^&#]*"
)


@dataclasses.dataclass(frozen=True)
class NormalizedDestination:
    original: str
    scheme: str
    host: str
    port: int
    origin: str
    path: str
    query: str = ""
    fragment: str = ""

    @property
    def url(self) -> str:
        return urlunsplit((self.scheme, self._netloc, self.path, self.query, self.fragment))

    @property
    def _netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = _DEFAULT_PORTS.get(self.scheme)
        return host if self.port == default else f"{host}:{self.port}"


@dataclasses.dataclass(frozen=True)
class ScopeRule:
    action: str
    destination: str
    reason: str = ""


@dataclasses.dataclass(frozen=True)
class SentinelDecision:
    allowed: bool
    decision: str
    reason: str
    destination: str
    source_action: str = ""
    actor: str = ""
    correlation_id: str = ""
    explicit_exception: bool = False

    @property
    def denied(self) -> bool:
        return not self.allowed


def _redact_destination(value: str) -> str:
    raw = str(value or "")
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        netloc = host
        if parsed.port is not None:
            netloc += f":{parsed.port}"
        result = urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
    except Exception:
        result = raw.split("#", 1)[0]
    return _SECRET_QUERY.sub(r"\1[REDACTED]", result)


def _idna_host(host: str) -> str:
    return host.encode("idna").decode("ascii").lower().rstrip(".")


def normalize_destination(url: str, *, base_url: str = "") -> NormalizedDestination:
    """Normalize a destination, raising ``ValueError`` for unsafe syntax."""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("empty_url")
    if base_url:
        raw = urljoin(base_url, raw)
    if "\\" in raw:
        raise ValueError("backslash_url")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in _SUPPORTED_SCHEMES:
        raise ValueError("unsupported_scheme")
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("userinfo_or_empty_host")
    try:
        host = _idna_host(parsed.hostname or "")
        port = parsed.port or _DEFAULT_PORTS[scheme]
    except (UnicodeError, ValueError, KeyError):
        raise ValueError("invalid_host_or_port") from None
    if not host:
        raise ValueError("empty_host")
    if port < 1 or port > 65535:
        raise ValueError("invalid_port")
    path = parsed.path or "/"
    trailing = path.endswith("/")
    path = posixpath.normpath("/" + path.lstrip("/"))
    if trailing and path != "/":
        path += "/"
    origin_host = f"[{host}]" if ":" in host else host
    default = _DEFAULT_PORTS[scheme]
    origin = f"{scheme}://{origin_host}" if port == default else f"{scheme}://{origin_host}:{port}"
    return NormalizedDestination(
        original=str(url or ""),
        scheme=scheme,
        host=host,
        port=port,
        origin=origin,
        path=path,
        query=parsed.query,
        fragment=parsed.fragment,
    )


def _path_within(path: str, scope: str) -> bool:
    scope = scope or "/"
    if path == scope:
        return True
    return path.startswith(scope.rstrip("/") + "/")


def _matches(destination: NormalizedDestination, pattern: str) -> bool:
    try:
        target = normalize_destination(pattern)
    except ValueError:
        # A path-only rule is useful for excludes and stays host-independent.
        if str(pattern).startswith("/"):
            return _path_within(destination.path, posixpath.normpath(str(pattern)))
        return False
    return (
        destination.origin == target.origin
        and _path_within(destination.path, target.path)
    )


class RuntimeScopeSentinel:
    """Final common boundary for all destination-bearing transports."""

    def __init__(
        self,
        policy: ScopePolicy | None = None,
        *,
        rules: Iterable[ScopeRule | Mapping[str, Any] | tuple[str, str]] = (),
        audit_hook: Callable[[dict[str, Any]], None] | None = None,
        audit_allows: bool = False,
        actor: str = "runtime",
    ) -> None:
        self.policy = policy
        self.rules = tuple(self._coerce_rule(rule) for rule in rules)
        self.audit_hook = audit_hook
        self.audit_allows = audit_allows
        self.actor = actor

    @staticmethod
    def _coerce_rule(rule: ScopeRule | Mapping[str, Any] | tuple[str, str]) -> ScopeRule:
        if isinstance(rule, ScopeRule):
            item = rule
        elif isinstance(rule, Mapping):
            item = ScopeRule(str(rule.get("action", "")), str(rule.get("destination", rule.get("url", ""))), str(rule.get("reason", "")))
        else:
            item = ScopeRule(str(rule[0]), str(rule[1]))
        if item.action not in {"allow", "deny", "explicit_exception"}:
            raise ValueError("invalid_scope_rule")
        return item

    def _emit(self, decision: SentinelDecision) -> SentinelDecision:
        if decision.allowed and not self.audit_allows:
            return decision
        event = dataclasses.asdict(decision)
        event["destination"] = _redact_destination(decision.destination)
        if self.audit_hook:
            try:
                self.audit_hook(event)
            except Exception:
                pass
        return decision

    def check_request(
        self,
        destination: str,
        *,
        source_action: str = "fetch",
        actor: str | None = None,
        correlation_id: str = "",
        base_url: str = "",
    ) -> SentinelDecision:
        correlation_id = correlation_id or str(uuid.uuid4())
        actor = actor or self.actor
        try:
            normalized = normalize_destination(destination, base_url=base_url)
        except Exception as exc:
            return self._emit(SentinelDecision(False, "deny", f"normalization_failed:{exc}", _redact_destination(destination), source_action, actor, correlation_id))

        # Denials are terminal.  Explicit exceptions override allows but never
        # a deny, which makes the exception auditable and non-dangerous.
        try:
            denies = [r for r in self.rules if r.action == "deny" and _matches(normalized, r.destination)]
            if self.policy and getattr(self.policy, "exclude_urls", ()):
                denies.extend(ScopeRule("deny", item, "excluded_url") for item in self.policy.exclude_urls if _matches(normalized, item))
                if not denies:
                    # engine の除外規約（ワイルドカード・query 固有 URL）とも揃える。
                    from .engine import is_url_excluded

                    if is_url_excluded(normalized.url, self.policy.exclude_urls):
                        denies.append(ScopeRule("deny", "", "excluded_url"))
            if denies:
                reason = next((r.reason for r in denies if r.reason), "explicit_deny")
                return self._emit(SentinelDecision(False, "deny", reason, normalized.url, source_action, actor, correlation_id))

            exceptions = [r for r in self.rules if r.action == "explicit_exception" and _matches(normalized, r.destination)]
            allows = [r for r in self.rules if r.action == "allow" and _matches(normalized, r.destination)]
            if exceptions:
                return self._emit(SentinelDecision(True, "explicit_exception", exceptions[0].reason or "explicit_exception", normalized.url, source_action, actor, correlation_id, True))
            if allows:
                return self._emit(SentinelDecision(True, "allow", allows[0].reason or "allowed", normalized.url, source_action, actor, correlation_id))

            if self.policy is not None:
                configured_scopes = tuple(getattr(self.policy, "target_urls", ()))
                configured_scopes += tuple(getattr(self.policy, "access_urls", ()))
                configured_scopes += tuple(getattr(self.policy, "allowed_external_origins", ()))
                configured_scopes += (getattr(self.policy, "login_url", ""),)
                if any(scope and _matches(normalized, scope) for scope in configured_scopes):
                    return self._emit(SentinelDecision(True, "allow", "configured_scope", normalized.url, source_action, actor, correlation_id))
                if getattr(self.policy, "allow_external", False):
                    return self._emit(SentinelDecision(True, "allow", "allow_external", normalized.url, source_action, actor, correlation_id))
                from .runtime_scope_guard import evaluate_scope

                legacy = evaluate_scope(normalized.url, self.policy)
                if legacy.allowed:
                    return self._emit(SentinelDecision(True, "allow", legacy.reason, normalized.url, source_action, actor, correlation_id))
        except Exception as exc:
            return self._emit(SentinelDecision(False, "deny", f"evaluation_failed:{type(exc).__name__}", normalized.url, source_action, actor, correlation_id))
        return self._emit(SentinelDecision(False, "deny", "out_of_scope_destination", normalized.url, source_action, actor, correlation_id))

    def check_redirect(self, current_url: str, location: str, **kwargs: Any) -> SentinelDecision:
        return self.check_request(location, base_url=current_url, source_action="redirect", **kwargs)

    @staticmethod
    def sanitize_cross_origin_headers(
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        source: str,
        destination: str,
    ) -> dict[str, str]:
        try:
            same = normalize_destination(source).origin == normalize_destination(destination).origin
        except Exception:
            same = False
        values = dict(headers)
        if same:
            return values
        return {key: value for key, value in values.items() if key.lower() not in _AUTH_HEADERS}

    def guard_transport_call(
        self,
        destination: str,
        send: Callable[..., Any],
        *args: Any,
        source_action: str = "fetch",
        base_url: str = "",
        **kwargs: Any,
    ) -> Any:
        decision = self.check_request(destination, source_action=source_action, base_url=base_url, correlation_id=str(kwargs.pop("correlation_id", "") or ""))
        if not decision.allowed:
            raise PermissionError(f"runtime scope denied: {decision.reason}")
        return send(*args, **kwargs)


def sanitize_cross_origin_headers(
    headers: Mapping[str, str] | Iterable[tuple[str, str]],
    source: str,
    destination: str,
) -> dict[str, str]:
    """Module-level transport adapter for header sanitization."""
    return RuntimeScopeSentinel.sanitize_cross_origin_headers(headers, source, destination)


def guard_transport_call(
    sentinel: RuntimeScopeSentinel,
    destination: str,
    send: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Call a transport only after the common sentinel has allowed it."""
    return sentinel.guard_transport_call(destination, send, *args, **kwargs)

