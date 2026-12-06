"""Unified typed plugin capability contract and fail-closed runtime boundary."""
from __future__ import annotations

import asyncio
import inspect
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Callable, Mapping

PLUGIN_SDK_API_VERSION = "1.0"
_PLUGIN_ID = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_SCHEMA_TYPES = {"object", "array", "string", "integer", "number", "boolean"}
_PERMISSION_KEYS = {"shell_exec", "arbitrary_script", "subprocess_exec"}
_SENSITIVE_KEYS = {"credential", "credentials", "password", "secret", "token", "api_key", "authorization"}
_INTERNAL_KEYS = {"internal", "private", "system", "prompt", "manifest"}


class PluginKind(str, Enum):
    SCANNER = "scanner"
    ORACLE = "oracle"
    PAYLOAD_STRATEGY = "payload_strategy"
    AGENT_TOOL = "agent_tool"


class StateChangeClass(IntEnum):
    READ_ONLY = 0
    CONTROLLED_WRITE = 1
    UNRESTRICTED = 2


class InvocationStatus(str, Enum):
    EXECUTED = "executed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    UNSUPPORTED = "unsupported"
    PREREQUISITE_MISSING = "prerequisite_missing"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    ERROR = "error"


@dataclass(frozen=True)
class PluginManifest:
    plugin_id: str
    kind: PluginKind | str
    api_version: str
    version: str
    entrypoint: str
    capabilities: tuple[str, ...] = ()
    required_services: tuple[str, ...] = ()
    supported_targets: tuple[str, ...] = ()
    supported_transports: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    state_change_class: StateChangeClass | str = StateChangeClass.READ_ONLY
    estimated_cost: float = 0.0
    optional_deps: tuple[str, ...] = ()
    policy_permissions: tuple[str, ...] = ()
    event_types: tuple[str, ...] = ()
    evidence_types: tuple[str, ...] = ()
    config_schema: Mapping[str, Any] = field(default_factory=dict)
    input_schema: Mapping[str, Any] = field(default_factory=lambda: {"type": "object"})
    ui_metadata: Mapping[str, Any] = field(default_factory=dict)
    risk_class: str = "low"
    allowed_roles: tuple[str, ...] = ()
    third_party: bool = False


@dataclass(frozen=True)
class RegisteredPlugin:
    manifest: PluginManifest
    handler: Callable[..., Any]
    source: str = "builtin"


@dataclass(frozen=True)
class CompactPluginSpec:
    name: str
    description: str
    input_schema: Mapping[str, Any]
    risk_class: str
    state_change_class: str


@dataclass
class PluginSelectionResult:
    selected: list[RegisteredPlugin] = field(default_factory=list)
    excluded: dict[str, list[str]] = field(default_factory=dict)
    compact_specs: list[CompactPluginSpec] = field(default_factory=list)


@dataclass
class PluginInvocationResult:
    invocation_id: str
    plugin_id: str
    kind: str
    status: InvocationStatus
    output: Any = None
    evidence_refs: list[str] = field(default_factory=list)
    coverage_status: str = ""
    error_code: str = ""
    error_message: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    try:
        return tuple(str(item) for item in value)
    except TypeError:
        return ()


def _enum(value: Any, enum_type: type[Enum]) -> Enum | None:
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        return None


def _enum_value(value: Any) -> str:
    return value.value if isinstance(value, Enum) else str(value)


def _validate_schema(schema: Any, path: str) -> None:
    if not isinstance(schema, Mapping):
        raise ValueError(f"{path} must be an object")
    schema_type = schema.get("type")
    if schema_type not in _SCHEMA_TYPES:
        raise ValueError(f"{path}.type is unsupported")
    if "properties" in schema:
        props = schema["properties"]
        if not isinstance(props, Mapping):
            raise ValueError(f"{path}.properties must be an object")
        for key, child in props.items():
            if not isinstance(key, str) or not key:
                raise ValueError(f"{path}.properties has an invalid key")
            _validate_schema(child, f"{path}.properties.{key}")
    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, (list, tuple)) or any(not isinstance(item, str) for item in required):
            raise ValueError(f"{path}.required is malformed")
        if "properties" in schema and any(item not in schema["properties"] for item in required):
            raise ValueError(f"{path}.required references an unknown property")
    if "items" in schema:
        _validate_schema(schema["items"], f"{path}.items")
    if "additionalProperties" in schema and not isinstance(schema["additionalProperties"], bool):
        raise ValueError(f"{path}.additionalProperties must be boolean")


def validate_manifest(manifest: PluginManifest) -> PluginManifest:
    if not isinstance(manifest, PluginManifest):
        raise ValueError("manifest must be PluginManifest")
    if not isinstance(manifest.plugin_id, str) or not _PLUGIN_ID.fullmatch(manifest.plugin_id):
        raise ValueError("invalid plugin_id")
    if _enum(manifest.kind, PluginKind) is None:
        raise ValueError("invalid plugin kind")
    if manifest.api_version != PLUGIN_SDK_API_VERSION:
        raise ValueError("unsupported api_version")
    if not manifest.version or not manifest.entrypoint:
        raise ValueError("version and entrypoint are required")
    state = _enum(manifest.state_change_class, StateChangeClass)
    if state is None:
        raise ValueError("invalid state_change_class")
    if not isinstance(manifest.estimated_cost, (int, float)) or isinstance(manifest.estimated_cost, bool):
        raise ValueError("estimated_cost must be numeric")
    if manifest.estimated_cost < 0:
        raise ValueError("estimated_cost must not be negative")
    _validate_schema(manifest.config_schema or {"type": "object"}, "config_schema")
    _validate_schema(manifest.input_schema, "input_schema")
    if manifest.risk_class not in {"low", "medium", "high", "critical"}:
        raise ValueError("invalid risk_class")
    declared_execution = set(_as_tuple(manifest.capabilities)) | set(_as_tuple(manifest.policy_permissions))
    if manifest.third_party and _PERMISSION_KEYS.intersection(declared_execution):
        raise ValueError("third-party arbitrary execution capability is forbidden")
    return manifest


def _match(value: str | None, supported: tuple[str, ...]) -> bool:
    return not value or not supported or "*" in supported or value in supported


def _validate_value(value: Any, schema: Mapping[str, Any], path: str = "input") -> None:
    kind = schema["type"]
    valid = {
        "object": isinstance(value, Mapping),
        "array": isinstance(value, (list, tuple)),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
    }[kind]
    if not valid:
        raise ValueError(f"{path} must be {kind}")
    if kind == "object":
        props = schema.get("properties", {})
        required = schema.get("required", ())
        for key in required:
            if key not in value:
                raise ValueError(f"{path}.{key} is required")
        if schema.get("additionalProperties", True) is False:
            unknown = set(value) - set(props)
            if unknown:
                raise ValueError(f"{path} has unknown fields")
        for key, child in props.items():
            if key in value:
                _validate_value(value[key], child, f"{path}.{key}")
    elif kind == "array" and "items" in schema:
        for index, item in enumerate(value):
            _validate_value(item, schema["items"], f"{path}[{index}]")


def _safe_context(context: Mapping[str, Any] | None) -> dict[str, Any]:
    def clean(key: str, value: Any) -> Any:
        lowered = key.lower()
        if lowered in _SENSITIVE_KEYS or any(part in lowered for part in _SENSITIVE_KEYS):
            return None
        if lowered in _INTERNAL_KEYS or lowered.startswith("_"):
            return None
        if isinstance(value, Mapping):
            return {str(k): cleaned for k, v in value.items() if (cleaned := clean(str(k), v)) is not None}
        if isinstance(value, (list, tuple)):
            return [item for item in value]
        return value
    return {str(key): value for key, raw in (context or {}).items() if (value := clean(str(key), raw)) is not None}


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, RegisteredPlugin] = {}
        self._dedupe: dict[tuple[str, str], PluginInvocationResult] = {}

    def register(self, manifest: PluginManifest, handler: Callable[..., Any], *, source: str = "builtin") -> RegisteredPlugin:
        validate_manifest(manifest)
        if not callable(handler):
            raise ValueError("handler must be callable")
        if manifest.plugin_id in self._plugins:
            raise ValueError("plugin_id collision")
        item = RegisteredPlugin(manifest, handler, source)
        self._plugins[manifest.plugin_id] = item
        return item

    def get(self, plugin_id: str) -> RegisteredPlugin:
        return self._plugins[plugin_id]

    def list(self, *, kind: PluginKind | str | None = None) -> list[RegisteredPlugin]:
        return [item for item in self._plugins.values() if kind is None or item.manifest.kind == kind]

    def unregister(self, plugin_id: str) -> None:
        self._plugins.pop(plugin_id)

    def register_builtin_scanners(self) -> int:
        from .scanners import SCANNERS
        count = 0
        for name, scanner_class in SCANNERS.items():
            manifest = PluginManifest(
                plugin_id=f"scanner.{name}", kind=PluginKind.SCANNER, api_version=PLUGIN_SDK_API_VERSION,
                version="builtin", entrypoint=f"{scanner_class.__module__}.{scanner_class.__name__}",
                capabilities=(name,), supported_targets=("web",), supported_transports=("http",),
                evidence_types=("finding",), risk_class="high",
            )
            try:
                self.register(manifest, lambda arguments, cls=scanner_class: {"scanner_class": cls, "arguments": arguments})
                count += 1
            except ValueError:
                if manifest.plugin_id not in self._plugins:
                    raise
        return count

    def register_builtin_agent_tools(self) -> int:
        from . import agent_grounding_tools
        count = 0
        for name, function in inspect.getmembers(agent_grounding_tools, inspect.isfunction):
            if function.__module__ != agent_grounding_tools.__name__ or name.startswith("_"):
                continue
            manifest = PluginManifest(
                plugin_id=f"agent_tool.{name}", kind=PluginKind.AGENT_TOOL, api_version=PLUGIN_SDK_API_VERSION,
                version="builtin", entrypoint=f"{function.__module__}.{name}", capabilities=("grounding",),
                supported_targets=("web",), supported_transports=("local",), evidence_types=("observation",),
                input_schema={"type": "object"}, risk_class="low",
            )
            try:
                self.register(manifest, function)
                count += 1
            except ValueError:
                if manifest.plugin_id not in self._plugins:
                    raise
        return count

    def select_plugins(self, *, kind: PluginKind | str | None = None, role: str = "", target: str = "",
                       transport: str = "", available_services: set[str] = frozenset(),
                       available_deps: set[str] = frozenset(), satisfied_preconditions: set[str] = frozenset(),
                       granted_permissions: set[str] = frozenset(),
                       max_state_change: StateChangeClass | str = StateChangeClass.UNRESTRICTED) -> PluginSelectionResult:
        ceiling = _enum(max_state_change, StateChangeClass)
        if ceiling is None:
            raise ValueError("invalid max_state_change")
        result = PluginSelectionResult()
        for item in self.list(kind=kind):
            manifest = item.manifest
            reasons: list[str] = []
            if role and manifest.allowed_roles and role not in manifest.allowed_roles: reasons.append("role_mismatch")
            if not _match(target, manifest.supported_targets): reasons.append("target_unsupported")
            if not _match(transport, manifest.supported_transports): reasons.append("transport_unsupported")
            if not set(manifest.required_services).issubset(available_services): reasons.append("service_missing")
            if not set(manifest.optional_deps).issubset(available_deps): reasons.append("dependency_missing")
            if not set(manifest.preconditions).issubset(satisfied_preconditions): reasons.append("precondition_missing")
            if not set(manifest.policy_permissions).issubset(granted_permissions): reasons.append("permission_denied")
            if _enum(manifest.state_change_class, StateChangeClass) > ceiling: reasons.append("state_change_exceeded")
            if reasons:
                result.excluded[manifest.plugin_id] = reasons
            else:
                result.selected.append(item)
                result.compact_specs.append(CompactPluginSpec(
                    manifest.plugin_id, str(manifest.ui_metadata.get("description", manifest.entrypoint)),
                    manifest.input_schema, manifest.risk_class, _enum_value(manifest.state_change_class),
                ))
        return result

    select_agent_tools = select_plugins

    def export_ui_metadata(self) -> list[dict[str, Any]]:
        return [{
            "id": item.manifest.plugin_id, "kind": _enum_value(item.manifest.kind),
            "title": item.manifest.ui_metadata.get("title", item.manifest.plugin_id),
            "category": item.manifest.ui_metadata.get("category", str(item.manifest.kind)),
            "description": item.manifest.ui_metadata.get("description", ""),
            "risk_class": item.manifest.risk_class,
            "state_change_class": _enum_value(item.manifest.state_change_class),
            "capabilities": list(item.manifest.capabilities),
            "available": True, "preconditions": list(item.manifest.preconditions),
        } for item in self._plugins.values()]

    def invoke_plugin(self, plugin_id: str, arguments: Mapping[str, Any] | None = None, *,
                      context: Mapping[str, Any] | None = None, granted_permissions: set[str] = frozenset(),
                      max_state_change: StateChangeClass | str = StateChangeClass.UNRESTRICTED,
                      available_services: set[str] = frozenset(), available_deps: set[str] = frozenset(),
                      satisfied_preconditions: set[str] = frozenset(), max_cost: float | None = None,
                      target: str = "", scope_validator: Callable[[str], bool] | Any | None = None,
                      invocation_id: str = "", idempotency_key: str = "", cancel_event: Any = None,
                      timeout: float | None = None, timeout_seconds: float | None = None) -> PluginInvocationResult:
        invocation_id = invocation_id or str(uuid.uuid4())
        item = self._plugins.get(plugin_id)
        kind = _enum_value(item.manifest.kind) if item else ""
        if not item:
            return PluginInvocationResult(invocation_id, plugin_id, kind, InvocationStatus.UNSUPPORTED, error_code="unknown_plugin")
        manifest = item.manifest
        def blocked(code: str, message: str, status: InvocationStatus = InvocationStatus.BLOCKED):
            return PluginInvocationResult(invocation_id, plugin_id, kind, status, error_code=code, error_message=message)
        try:
            _validate_value(arguments or {}, manifest.input_schema)
        except ValueError as exc:
            return blocked("invalid_input", str(exc))
        ceiling = _enum(max_state_change, StateChangeClass)
        if ceiling is None or _enum(manifest.state_change_class, StateChangeClass) > ceiling:
            return blocked("state_change_exceeded", "runtime state-change ceiling exceeded")
        if not set(manifest.policy_permissions).issubset(granted_permissions):
            return blocked("permission_denied", "granted permissions are insufficient")
        if not set(manifest.required_services).issubset(available_services):
            return blocked("service_missing", "required service is unavailable", InvocationStatus.PREREQUISITE_MISSING)
        if not set(manifest.optional_deps).issubset(available_deps):
            return blocked("dependency_missing", "required dependency is unavailable", InvocationStatus.PREREQUISITE_MISSING)
        if not set(manifest.preconditions).issubset(satisfied_preconditions):
            return blocked("precondition_missing", "precondition is not satisfied", InvocationStatus.PREREQUISITE_MISSING)
        if max_cost is not None and manifest.estimated_cost > max_cost:
            return blocked("budget_exceeded", "estimated cost exceeds budget")
        if target and scope_validator is not None:
            allowed = scope_validator.check_request(target, source_action="plugin", correlation_id=invocation_id).allowed if hasattr(scope_validator, "check_request") else bool(scope_validator(target))
            if not allowed:
                return blocked("scope_denied", "target is outside the runtime scope")
        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: bool(cancel_event))():
            return blocked("cancelled", "invocation was cancelled", InvocationStatus.CANCELLED)
        if timeout is not None and timeout_seconds is not None and timeout != timeout_seconds:
            return blocked("invalid_timeout", "timeout and timeout_seconds must match")
        timeout_value = timeout_seconds if timeout_seconds is not None else timeout
        if timeout_value is not None and (
            isinstance(timeout_value, bool)
            or not isinstance(timeout_value, (int, float))
            or not math.isfinite(timeout_value)
            or timeout_value <= 0
        ):
            return blocked("invalid_timeout", "timeout must be a positive finite number")
        dedupe_key = (plugin_id, idempotency_key)
        if idempotency_key and dedupe_key in self._dedupe:
            prior = self._dedupe[dedupe_key]
            return PluginInvocationResult(invocation_id, plugin_id, kind, InvocationStatus.SKIPPED,
                                          output=prior.output, metadata={"deduplicated": True, "source_invocation_id": prior.invocation_id})
        safe_context = _safe_context(context)
        try:
            if timeout_value is not None and not inspect.iscoroutinefunction(item.handler):
                outcome: dict[str, Any] = {}

                def run_sync_handler() -> None:
                    try:
                        value = item.handler(arguments or {}, context=safe_context)
                        if inspect.isawaitable(value):
                            value = asyncio.run(value)
                        outcome["value"] = value
                    except Exception as exc:
                        outcome["error"] = exc

                worker = threading.Thread(target=run_sync_handler, daemon=True)
                worker.start()
                worker.join(timeout=timeout_value)
                if worker.is_alive():
                    return blocked(
                        "timeout",
                        f"handler did not finish within {timeout_value:g} seconds; execution continues in the background",
                        InvocationStatus.TIMEOUT,
                    )
                if "error" in outcome:
                    raise outcome["error"]
                value = outcome.get("value")
            else:
                value = item.handler(arguments or {}, context=safe_context)
                if inspect.isawaitable(value):
                    value = asyncio.run(asyncio.wait_for(value, timeout=timeout_value)) if timeout_value else asyncio.run(value)
        except asyncio.TimeoutError:
            return blocked("timeout", "handler exceeded timeout", InvocationStatus.TIMEOUT)
        except Exception as exc:
            return blocked("handler_error", f"handler failed: {type(exc).__name__}", InvocationStatus.ERROR)
        result = PluginInvocationResult(invocation_id, plugin_id, kind, InvocationStatus.EXECUTED,
                                        output=value, coverage_status="covered",
                                        evidence_refs=list((value or {}).get("evidence_refs", [])) if isinstance(value, Mapping) else [])
        if idempotency_key:
            self._dedupe[dedupe_key] = result
        return result


def register_builtin_scanners(registry: PluginRegistry) -> int:
    """Adapt the canonical scanner registry without copying scanner logic."""
    return registry.register_builtin_scanners()


def register_builtin_agent_tools(registry: PluginRegistry) -> int:
    """Adapt deterministic grounding functions from their canonical module."""
    return registry.register_builtin_agent_tools()
