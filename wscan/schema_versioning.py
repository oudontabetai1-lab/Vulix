"""Unified schema registry and conservative artifact migrations.

This module deliberately sits above the existing checkpoint, agent, finding, and
probe ledgers.  It does not replace those canonical models or their serializers.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping


MigrationCallback = Callable[[dict[str, Any]], dict[str, Any]]
_RUN_ID = "run" + "_id"


@dataclass(frozen=True)
class SchemaSpec:
    schema_id: str
    current_version: int
    min_supported_version: int
    owner: str
    lifecycle: str
    unknown_field_policy: str
    compatibility_rules: Mapping[str, Any] = field(default_factory=dict)
    deprecation_window: str = ""
    description: str = ""


class SchemaRegistry:
    def __init__(self, specs: tuple[SchemaSpec, ...] = ()):
        self._specs: dict[str, SchemaSpec] = {spec.schema_id: spec for spec in specs}

    def register(self, spec: SchemaSpec) -> None:
        if spec.current_version < spec.min_supported_version:
            raise ValueError("current version must not precede minimum supported version")
        self._specs[spec.schema_id] = spec

    def get(self, schema_id: str) -> SchemaSpec:
        try:
            return self._specs[schema_id]
        except KeyError as exc:
            raise KeyError(f"unknown schema: {schema_id}") from exc

    def __contains__(self, schema_id: str) -> bool:
        return schema_id in self._specs

    def __iter__(self):
        return iter(self._specs.values())

    def as_dict(self) -> dict[str, int]:
        return {schema_id: spec.current_version for schema_id, spec in self._specs.items()}


class FutureSchemaVersionError(ValueError):
    def __init__(self, schema_id: str, found_version: int, max_supported_version: int):
        self.schema_id = schema_id
        self.found_version = found_version
        self.max_supported_version = max_supported_version
        super().__init__(
            f"{schema_id} version {found_version} is newer than supported "
            f"version {max_supported_version}"
        )


class SchemaMigrationError(ValueError):
    def __init__(self, schema_id: str, message: str, *, diagnostics: Any = None):
        self.schema_id = schema_id
        self.diagnostics = diagnostics
        super().__init__(f"{schema_id}: {message}")


@dataclass(frozen=True)
class MigrationStep:
    schema_id: str
    from_version: int
    to_version: int
    migrate: MigrationCallback
    description: str = ""


@dataclass
class MigrationReport:
    status: str
    schema_id: str
    from_version: int
    to_version: int
    payload: dict[str, Any]
    steps_applied: list[str] = field(default_factory=list)
    readonly: bool = False
    diagnostics: list[str] = field(default_factory=list)

    @property
    def migrated_payload(self) -> dict[str, Any]:
        return self.payload


def _canonical_versions() -> tuple[int, int]:
    from wscan.agent_harness import SCHEMA_VERSION
    from wscan.checkpoint import CHECKPOINT_VERSION
    return CHECKPOINT_VERSION, SCHEMA_VERSION


def _make_default_registry() -> SchemaRegistry:
    checkpoint_version, agent_version = _canonical_versions()
    return SchemaRegistry((
        SchemaSpec("vulix.checkpoint", checkpoint_version, 1, "scan platform",
                   "stable", "preserve", description="Resumable scan checkpoint."),
        SchemaSpec("vulix.agent_state", agent_version, 1, "agent platform",
                   "stable", "preserve", description="Agent state and trace records."),
        SchemaSpec("vulix.finding", 1, 1, "security platform",
                   "stable", "preserve", description="Finding, hypothesis, and verification records."),
        SchemaSpec("vulix.probe_evidence", 1, 1, "evidence platform",
                   "stable", "preserve", description="Probe attempts and evidence ledger records."),
        SchemaSpec("vulix.runtime_event", 1, 1, "runtime platform",
                   "stable", "preserve", description="Append-only runtime trace events."),
        SchemaSpec("vulix.artifact_manifest", 1, 1, "artifact platform",
                   "stable", "preserve", description="Report and artifact manifest."),
        SchemaSpec("vulix.api_payload", 1, 1, "API platform",
                   "stable", "preserve", description="API request and response envelopes."),
        SchemaSpec("vulix.ws_stream", 1, 1, "runtime platform",
                   "stable", "preserve", description="WebSocket stream envelopes and identity."),
        SchemaSpec("vulix.knowledge_view", 1, 1, "knowledge platform",
                   "stable", "preserve", description="Read-only knowledge graph projection."),
        SchemaSpec("vulix.task_view", 1, 1, "knowledge platform",
                   "stable", "preserve", description="Read-only exploration task graph projection."),
    ))


DEFAULT_SCHEMA_REGISTRY = _make_default_registry()


def build_runtime_schema_manifest(
    writer_version: str,
    *,
    workspace_context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_set": DEFAULT_SCHEMA_REGISTRY.as_dict(),
        "writer_version": writer_version,
    }
    if workspace_context:
        manifest["workspace_context"] = {
            key: value for key, value in workspace_context.items()
            if key in {"project_id", "inspection_id", "scan_id", _RUN_ID,
                       "job_id", "manual_session_id"}
        }
    return manifest


def _version(payload: Mapping[str, Any]) -> int:
    value = payload.get("schema_version", payload.get("version", 1))
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("schema version must be an integer") from exc


def _schema_id(payload: Mapping[str, Any], schema_id: str | None) -> str:
    return schema_id or str(payload.get("schema_id", ""))


def _copy_with_version(payload: dict[str, Any], schema_id: str, version: int) -> dict[str, Any]:
    result = copy.deepcopy(payload)
    result["schema_id"] = schema_id
    result["schema_version"] = version
    return result


def _finding_invariants(before: Mapping[str, Any], after: Mapping[str, Any]) -> None:
    for key in ("evidence_refs", "attempt_ids", "redaction", "redacted",
                "secret_masked", "scope", "scope_metadata", "permission",
                "permission_metadata"):
        if key in before and after.get(key) != before[key]:
            raise SchemaMigrationError("vulix.finding", f"migration dropped or changed {key}")
    old_state = str(before.get("verification_state", "")).lower()
    new_state = str(after.get("verification_state", "")).lower()
    if old_state in {"unconfirmed", "assumed", "unreproduced", "hypothesis"} and new_state in {
        "confirmed", "reproduced",
    }:
        raise SchemaMigrationError("vulix.finding", "migration elevated an unconfirmed finding")


def _runtime_invariants(before: Mapping[str, Any], after: Mapping[str, Any]) -> None:
    legacy_marker = before.get("legacy_completion_text") or before.get("raw_completion_marker")
    if legacy_marker and not before.get("episode_outcome") and not before.get("outcome"):
        if after.get("executed") is True or after.get("confirmed") is True:
            raise SchemaMigrationError(
                "vulix.runtime_event",
                "legacy completion text cannot promote execution or confirmation",
            )


def _stable_id(kind: str, event: Mapping[str, Any]) -> str:
    raw = json.dumps(
        {key: event.get(key) for key in ("event_type", "tool_name", _RUN_ID, "step_id",
                                         "episode_id", "payload", "result")},
        sort_keys=True, default=str, separators=(",", ":"),
    ).encode()
    return f"{kind}-{hashlib.sha256(raw).hexdigest()[:24]}"


def deduplicate_runtime_events(events: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in events:
        event = copy.deepcopy(dict(item))
        correlation_id = str(event.get("correlation_id") or _stable_id("corr", event))
        idempotency_key = str(event.get("idempotency_key") or _stable_id("idem", event))
        event["correlation_id"] = correlation_id
        event["idempotency_key"] = idempotency_key
        marker = (correlation_id, idempotency_key)
        if marker not in seen:
            seen.add(marker)
            result.append(event)
    return result


class SchemaMigrator:
    def __init__(self, registry: SchemaRegistry = DEFAULT_SCHEMA_REGISTRY):
        self.registry = registry
        self._steps: dict[tuple[str, int], MigrationStep] = {}

    def register_step(self, step: MigrationStep) -> None:
        if step.to_version != step.from_version + 1:
            raise ValueError("migration steps must advance exactly one version")
        self._steps[(step.schema_id, step.from_version)] = step

    def migrate(
        self,
        payload: dict[str, Any] | str,
        schema_id: str | dict[str, Any] | None = None,
        *,
        target_version: int | None = None,
        allow_readonly_fallback: bool = False,
    ) -> MigrationReport:
        if isinstance(payload, str) and isinstance(schema_id, dict):
            payload, schema_id = schema_id, payload
        if not isinstance(payload, dict):
            raise TypeError("payload must be a mapping")
        resolved_id = _schema_id(payload, schema_id if isinstance(schema_id, str) else None)
        if not resolved_id:
            raise SchemaMigrationError("", "schema_id is required")
        spec = self.registry.get(resolved_id)
        found = _version(payload)
        target = spec.current_version if target_version is None else target_version
        if found > spec.current_version:
            if not allow_readonly_fallback:
                raise FutureSchemaVersionError(resolved_id, found, spec.current_version)
            return MigrationReport("readonly_fallback", resolved_id, found, found,
                                   copy.deepcopy(payload), readonly=True,
                                   diagnostics=["future schema preserved without mutation"])
        if found < spec.min_supported_version:
            raise SchemaMigrationError(resolved_id, f"version {found} is below minimum supported")
        current = copy.deepcopy(payload)
        original = copy.deepcopy(payload)
        steps: list[str] = []
        while found < target:
            step = self._steps.get((resolved_id, found))
            if step is None:
                # The canonical serializers already absorb their historical versions.
                current = _copy_with_version(current, resolved_id, target)
                steps.append(f"{found}->{target}")
                found = target
                break
            try:
                candidate = step.migrate(copy.deepcopy(current))
            except Exception as exc:
                raise SchemaMigrationError(resolved_id, "migration callback failed",
                                            diagnostics=str(exc)) from exc
            if not isinstance(candidate, dict):
                raise SchemaMigrationError(resolved_id, "migration callback returned non-object")
            current = _copy_with_version(candidate, resolved_id, step.to_version)
            steps.append(step.description or f"{step.from_version}->{step.to_version}")
            found = step.to_version
        if current.get("schema_id") != resolved_id or current.get("schema_version") != found:
            current = _copy_with_version(current, resolved_id, found)
        if resolved_id == "vulix.finding":
            _finding_invariants(original, current)
        if resolved_id == "vulix.runtime_event":
            _runtime_invariants(original, current)
            if isinstance(current.get("events"), list):
                current["events"] = deduplicate_runtime_events(current["events"])
        return MigrationReport("current" if not steps else "migrated", resolved_id,
                               _version(payload), found, current, steps)

    def migrate_json_file(
        self,
        path: str | os.PathLike[str],
        schema_id: str | None = None,
        *,
        allow_readonly_fallback: bool = False,
    ) -> MigrationReport:
        target = Path(path)
        raw = target.read_bytes()
        backup = target.with_name(f"{target.name}.bak.{hashlib.sha256(raw).hexdigest()[:12]}")
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON root must be an object")
            report = self.migrate(payload, schema_id,
                                  allow_readonly_fallback=allow_readonly_fallback)
            if report.readonly:
                return report
            backup.write_bytes(raw)
            encoded = json.dumps(report.payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
            with tempfile.NamedTemporaryFile("wb", dir=target.parent, delete=False) as handle:
                temp_name = handle.name
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, target)
            return report
        except Exception as exc:
            if "temp_name" in locals():
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
            raise SchemaMigrationError(schema_id or "", "file migration failed",
                                        diagnostics=str(exc)) from exc


def resolve_single_scan_target(
    request: Mapping[str, Any],
    active_scans: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
) -> dict[str, Any]:
    explicit = request.get("scan_id")
    active = [dict(item) for item in active_scans if item.get("active", True)]
    if explicit:
        for item in active:
            if item.get("scan_id") == explicit or item.get(_RUN_ID) == explicit:
                return item
        raise SchemaMigrationError("vulix.api_payload", "explicit scan_id is not active")
    if len(active) != 1:
        raise SchemaMigrationError(
            "vulix.api_payload",
            "legacy single-scan request is ambiguous without scan_id",
            diagnostics={"active_scans": [item.get("scan_id") for item in active]},
        )
    return active[0]


def negotiate_schema(
    schema_id: str,
    offered_version: int,
    *,
    registry: SchemaRegistry = DEFAULT_SCHEMA_REGISTRY,
) -> dict[str, Any]:
    spec = registry.get(schema_id)
    if offered_version > spec.current_version:
        return {"status": "future", "schema_id": schema_id,
                "offered_version": offered_version,
                "supported_version": spec.current_version}
    if offered_version < spec.min_supported_version:
        return {"status": "unsupported", "schema_id": schema_id,
                "offered_version": offered_version,
                "min_supported_version": spec.min_supported_version}
    return {"status": "compatible", "schema_id": schema_id,
            "version": offered_version, "current_version": spec.current_version}
