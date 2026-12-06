import asyncio
import time

import pytest

from wscan.plugin_sdk import (
    InvocationStatus,
    PluginKind,
    PluginManifest,
    PluginRegistry,
    StateChangeClass,
    validate_manifest,
    PLUGIN_SDK_API_VERSION,
)


def manifest(plugin_id="demo.tool", **changes):
    data = dict(
        plugin_id=plugin_id,
        kind=PluginKind.AGENT_TOOL,
        api_version=PLUGIN_SDK_API_VERSION,
        version="1",
        entrypoint="tests.demo",
        input_schema={"type": "object", "properties": {"count": {"type": "integer"}}, "required": ["count"], "additionalProperties": False},
        ui_metadata={"title": "Demo", "category": "test", "description": "safe demo"},
    )
    data.update(changes)
    return PluginManifest(**data)


def test_manifest_validation_is_fail_closed():
    with pytest.raises(ValueError):
        validate_manifest(manifest("Bad ID"))
    with pytest.raises(ValueError):
        validate_manifest(manifest(api_version="9.0"))
    with pytest.raises(ValueError):
        validate_manifest(manifest(third_party=True, capabilities=("shell_exec",)))
    with pytest.raises(ValueError):
        validate_manifest(manifest(input_schema={"type": "made_up"}))


def test_registry_rejects_collisions_and_projects_ui():
    registry = PluginRegistry()
    registry.register(manifest(), lambda args, **_: {"evidence_refs": ["e1"]})
    with pytest.raises(ValueError):
        registry.register(manifest(), lambda args, **_: None)
    item = registry.export_ui_metadata()[0]
    assert item["id"] == "demo.tool"
    assert "entrypoint" not in item and "input_schema" not in item


def test_builtin_scanner_adapter_uses_existing_registry():
    registry = PluginRegistry()
    count = registry.register_builtin_scanners()
    assert count > 10
    assert registry.get("scanner.xss").manifest.kind == PluginKind.SCANNER


def test_builtin_grounding_adapter_uses_existing_functions():
    registry = PluginRegistry()
    count = registry.register_builtin_agent_tools()
    assert count > 1
    assert registry.list(kind=PluginKind.AGENT_TOOL)


def test_selection_filters_and_compact_specs():
    registry = PluginRegistry()
    registry.register(manifest(
        kind=PluginKind.ORACLE, allowed_roles=("reviewer",), supported_targets=("web",),
        supported_transports=("http",), required_services=("oracle",), optional_deps=("dep",),
        preconditions=("logged_in",), policy_permissions=("observe",),
        state_change_class=StateChangeClass.READ_ONLY,
    ), lambda args, **_: {})
    registry.register(manifest("write.tool", kind=PluginKind.PAYLOAD_STRATEGY,
                               state_change_class=StateChangeClass.CONTROLLED_WRITE),
                     lambda args, **_: {})
    result = registry.select_plugins(role="reviewer", target="web", transport="http",
                                    available_services={"oracle"}, available_deps={"dep"},
                                    satisfied_preconditions={"logged_in"}, granted_permissions={"observe"},
                                    max_state_change=StateChangeClass.READ_ONLY)
    assert [item.manifest.plugin_id for item in result.selected] == ["demo.tool"]
    assert result.excluded["write.tool"] == ["state_change_exceeded"]
    assert result.compact_specs[0].input_schema["type"] == "object"


def test_runtime_blocks_escalation_and_redacts_context():
    seen = {}
    def handler(args, *, context):
        seen.update(context)
        return {"evidence_refs": ["e"]}
    registry = PluginRegistry()
    registry.register(manifest(policy_permissions=("observe",)), handler)
    blocked = registry.invoke_plugin("demo.tool", {"count": 1}, context={"password": "x", "_private": "y"},
                                     granted_permissions=set())
    assert blocked.status == InvocationStatus.BLOCKED
    executed = registry.invoke_plugin("demo.tool", {"count": 1}, context={"password": "x", "region": "local"},
                                      granted_permissions={"observe"})
    assert executed.status == InvocationStatus.EXECUTED
    assert seen == {"region": "local"}


def test_non_finding_statuses_are_preserved():
    registry = PluginRegistry()
    registry.register(manifest("bad.tool"), lambda args, **_: (_ for _ in ()).throw(RuntimeError("bad")))
    result = registry.invoke_plugin("bad.tool", {"count": 1})
    assert result.status == InvocationStatus.ERROR
    assert result.status != InvocationStatus.EXECUTED
    assert result.coverage_status == ""


def test_missing_prerequisites_and_unknown_plugins_are_distinct():
    registry = PluginRegistry()
    registry.register(manifest("needs.service", required_services=("mail",)), lambda args, **_: {})
    missing = registry.invoke_plugin("needs.service", {"count": 1})
    unknown = registry.invoke_plugin("absent.tool", {"count": 1})
    assert missing.status == InvocationStatus.PREREQUISITE_MISSING
    assert unknown.status == InvocationStatus.UNSUPPORTED


def test_timeout_status_is_not_a_finding():
    registry = PluginRegistry()
    registry.register(manifest("slow.tool"), lambda args, **_: (time.sleep(0.01), {})[1])
    result = registry.invoke_plugin("slow.tool", {"count": 1}, timeout=0.001)
    assert result.status == InvocationStatus.TIMEOUT


def test_input_schema_rejects_bool_as_integer():
    registry = PluginRegistry()
    registry.register(manifest(), lambda args, **_: args)
    result = registry.invoke_plugin("demo.tool", {"count": True})
    assert result.error_code == "invalid_input"


def test_idempotency_cancellation_and_timeout():
    registry = PluginRegistry()
    calls = []
    registry.register(manifest(), lambda args, **_: calls.append(args) or {"value": 1})
    first = registry.invoke_plugin("demo.tool", {"count": 1}, idempotency_key="same")
    second = registry.invoke_plugin("demo.tool", {"count": 1}, idempotency_key="same")
    assert first.status == InvocationStatus.EXECUTED
    assert second.status == InvocationStatus.SKIPPED
    assert len(calls) == 1
    cancelled = registry.invoke_plugin("demo.tool", {"count": 1}, cancel_event=True)
    assert cancelled.status == InvocationStatus.CANCELLED


def test_idempotency_is_scoped_to_plugin():
    registry = PluginRegistry()
    registry.register(manifest("first.tool"), lambda args, **_: {"value": "first"})
    registry.register(manifest("second.tool"), lambda args, **_: {"value": "second"})
    first = registry.invoke_plugin("first.tool", {"count": 1}, idempotency_key="same")
    second = registry.invoke_plugin("second.tool", {"count": 1}, idempotency_key="same")
    assert first.output == {"value": "first"}
    assert second.output == {"value": "second"}
    assert first.status == second.status == InvocationStatus.EXECUTED


def test_idempotency_cache_does_not_bypass_permissions():
    registry = PluginRegistry()
    registry.register(manifest("protected.tool", policy_permissions=("observe",)), lambda args, **_: {"value": 1})
    cached = registry.invoke_plugin("protected.tool", {"count": 1}, granted_permissions={"observe"},
                                    idempotency_key="same")
    blocked = registry.invoke_plugin("protected.tool", {"count": 1}, idempotency_key="same")
    assert cached.status == InvocationStatus.EXECUTED
    assert blocked.status == InvocationStatus.BLOCKED
    assert blocked.error_code == "permission_denied"


def test_sync_timeout_returns_without_waiting_for_handler():
    registry = PluginRegistry()
    registry.register(manifest("slow.tool"), lambda args, **_: (time.sleep(0.5), {})[1])
    assert registry.invoke_plugin("slow.tool", {"count": 1}, timeout_seconds=True).error_code == "invalid_timeout"
    assert registry.invoke_plugin("slow.tool", {"count": 1}, timeout_seconds=0).error_code == "invalid_timeout"
    started = time.monotonic()
    result = registry.invoke_plugin("slow.tool", {"count": 1}, idempotency_key="same", timeout_seconds=0.05)
    elapsed = time.monotonic() - started
    assert result.status == InvocationStatus.TIMEOUT
    assert elapsed < 0.4
    retry = registry.invoke_plugin("slow.tool", {"count": 1}, idempotency_key="same", timeout_seconds=0.05)
    assert retry.status == InvocationStatus.TIMEOUT


def test_scope_and_budget_boundaries():
    registry = PluginRegistry()
    registry.register(manifest(estimated_cost=4), lambda args, **_: {})
    budget = registry.invoke_plugin("demo.tool", {"count": 1}, max_cost=1)
    assert budget.error_code == "budget_exceeded"
    scope = registry.invoke_plugin("demo.tool", {"count": 1}, target="https://outside.invalid",
                                   scope_validator=lambda _: False)
    assert scope.error_code == "scope_denied"


def test_async_handler_and_timeout_status():
    registry = PluginRegistry()
    async def handler(args, **_):
        await asyncio.sleep(0)
        return {"ok": True}
    registry.register(manifest(), handler)
    result = registry.invoke_plugin("demo.tool", {"count": 1}, timeout=1)
    assert result.status == InvocationStatus.EXECUTED


def test_skill_boundary_is_not_an_executable_plugin():
    registry = PluginRegistry()
    assert registry.list(kind=PluginKind.AGENT_TOOL) == []
    assert not hasattr(registry, "register_skill")
