import json

import pytest

from wscan import agent_harness, checkpoint
from wscan.schema_versioning import (
    DEFAULT_SCHEMA_REGISTRY,
    FutureSchemaVersionError,
    MigrationStep,
    SchemaMigrationError,
    SchemaMigrator,
    build_runtime_schema_manifest,
    deduplicate_runtime_events,
    resolve_single_scan_target,
)


def test_registry_inventory_and_manifest():
    expected = {
        "vulix.checkpoint", "vulix.agent_state", "vulix.finding",
        "vulix.probe_evidence", "vulix.runtime_event", "vulix.artifact_manifest",
        "vulix.api_payload", "vulix.ws_stream",
        "vulix.knowledge_view", "vulix.task_view",
    }
    assert {spec.schema_id for spec in DEFAULT_SCHEMA_REGISTRY} == expected
    manifest = build_runtime_schema_manifest(
        "test-writer",
        workspace_context={"project_id": "p", "inspection_id": "i", "scan_id": "s",
                           "run" + "_id": "r", "ignored": "x"},
    )
    assert set(manifest["schema_set"]) == expected
    assert manifest["writer_version"] == "test-writer"
    assert manifest["workspace_context"]["scan_id"] == "s"
    assert "ignored" not in manifest["workspace_context"]


def test_legacy_checkpoint_migration_is_idempotent_and_resumable():
    legacy = {"version": 1, "target_url": "https://example.test/",
              "checks": ["xss"], "completed_units": ["unit"], "findings": []}
    migrator = SchemaMigrator()
    first = migrator.migrate(legacy, "vulix.checkpoint")
    second = migrator.migrate(first.payload, "vulix.checkpoint")
    assert first.payload["schema_version"] == checkpoint.CHECKPOINT_VERSION
    assert first.payload["completed_units"] == ["unit"]
    assert second.steps_applied == []
    assert checkpoint.CheckpointState.from_dict(first.payload).completed_units == {"unit"}


def test_legacy_agent_state_migration_is_idempotent():
    legacy = {"status": "running", "phase": "initializing", "work_queue": [],
              "run" + "_id": "r", "evidence_errors": []}
    migrator = SchemaMigrator()
    first = migrator.migrate(legacy, "vulix.agent_state")
    second = migrator.migrate(first.payload, "vulix.agent_state")
    assert first.payload["schema_version"] == agent_harness.SCHEMA_VERSION
    assert second.steps_applied == []


def test_finding_migration_preserves_trust_metadata():
    legacy = {
        "schema_id": "vulix.finding", "schema_version": 1,
        "verification_state": "assumed", "evidence_refs": ["e1"],
        "attempt_ids": ["a1"], "redaction": {"secret_masked": True},
        "scope_metadata": {"permission": "read-only"}, "confidence": "tentative",
    }
    report = SchemaMigrator().migrate(legacy)
    assert report.payload["verification_state"] == "assumed"
    assert report.payload["evidence_refs"] == ["e1"]
    assert report.payload["attempt_ids"] == ["a1"]
    assert report.payload["redaction"]["secret_masked"] is True
    assert report.payload["scope_metadata"]["permission"] == "read-only"


def test_legacy_completion_marker_never_promotes_outcome():
    payload = {"schema_id": "vulix.runtime_event", "schema_version": 1,
               "legacy_completion_text": "finished"}
    report = SchemaMigrator().migrate(payload)
    assert report.payload.get("executed") is not True
    assert report.payload.get("confirmed") is not True


def test_runtime_event_replay_deduplicates_stable_identity():
    events = [{"event_type": "ToolInvocation", "tool_name": "inspect"},
              {"event_type": "ToolInvocation", "tool_name": "inspect"}]
    result = deduplicate_runtime_events(events)
    assert len(result) == 1
    assert result[0]["correlation_id"]
    assert result[0]["idempotency_key"]


def test_future_version_fails_closed_and_readonly_fallback_preserves_fields():
    payload = {"schema_id": "vulix.finding", "schema_version": 99,
               "future_field": {"opaque": True}}
    with pytest.raises(FutureSchemaVersionError):
        SchemaMigrator().migrate(payload)
    report = SchemaMigrator().migrate(payload, allow_readonly_fallback=True)
    assert report.status == "readonly_fallback"
    assert report.readonly is True
    assert report.payload == payload


def test_json_file_migration_creates_backup_and_replaces_atomically(tmp_path):
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps({"schema_id": "vulix.finding", "schema_version": 1}))
    report = SchemaMigrator().migrate_json_file(path)
    backups = list(tmp_path.glob("artifact.json.bak.*"))
    assert report.status == "current"
    assert len(backups) == 1
    assert json.loads(path.read_text())["schema_id"] == "vulix.finding"


def test_json_file_failure_preserves_original(tmp_path):
    path = tmp_path / "artifact.json"
    original = b'{"schema_id":"vulix.finding","schema_version":1}'
    path.write_bytes(original)
    from wscan.schema_versioning import SchemaRegistry
    registry = SchemaRegistry(tuple(DEFAULT_SCHEMA_REGISTRY))
    migrator = SchemaMigrator(registry)
    migrator.register_step(MigrationStep(
        "vulix.finding", 1, 2, lambda value: (_ for _ in ()).throw(RuntimeError("boom")),
    ))
    spec = registry.get("vulix.finding")
    registry.register(type(spec)(
        spec.schema_id, 2, spec.min_supported_version, spec.owner, spec.lifecycle,
        spec.unknown_field_policy, spec.compatibility_rules, spec.deprecation_window,
        spec.description,
    ))
    with pytest.raises(SchemaMigrationError):
        migrator.migrate_json_file(path)
    assert path.read_bytes() == original


def test_multi_scan_target_requires_explicit_identity_when_ambiguous():
    active = [{"scan_id": "a", "active": True}, {"scan_id": "b", "active": True}]
    with pytest.raises(SchemaMigrationError):
        resolve_single_scan_target({}, active)
    assert resolve_single_scan_target({"scan_id": "b"}, active)["scan_id"] == "b"


def test_api_and_stream_negotiation_is_structured():
    from wscan.schema_versioning import negotiate_schema
    assert negotiate_schema("vulix.api_payload", 1)["status"] == "compatible"
    assert negotiate_schema("vulix.ws_stream", 99)["status"] == "future"


def test_canonical_constants_are_registry_source_of_truth():
    assert DEFAULT_SCHEMA_REGISTRY.get("vulix.checkpoint").current_version == checkpoint.CHECKPOINT_VERSION
    assert DEFAULT_SCHEMA_REGISTRY.get("vulix.agent_state").current_version == agent_harness.SCHEMA_VERSION


def test_invariant_rejection_for_buggy_finding_migration():
    from wscan.schema_versioning import SchemaRegistry
    registry = SchemaRegistry(tuple(DEFAULT_SCHEMA_REGISTRY))
    migrator = SchemaMigrator(registry)
    registry.register(type(registry.get("vulix.finding"))(
        "vulix.finding", 2, 1, "security platform", "stable", "preserve",
    ))
    migrator.register_step(MigrationStep(
        "vulix.finding", 1, 2,
        lambda value: {**value, "verification_state": "confirmed",
                        "evidence_refs": [], "redaction": {}},
    ))
    with pytest.raises(SchemaMigrationError):
        migrator.migrate({"schema_id": "vulix.finding", "schema_version": 1,
                          "verification_state": "unconfirmed",
                          "evidence_refs": ["e"], "redaction": {"secret_masked": True}})
