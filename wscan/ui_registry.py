"""Read-only projection for the UI feature and evidence viewer registry."""
from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from typing import Any

UI_REGISTRY_API_VERSION = "1.0"
UI_REGISTRY_KIND = "ui_feature_viewer_registry"
BUILTIN_EVIDENCE_TYPES = ("http", "json", "dom", "screenshot", "timeline")
# 画面が照会する viewer（Findings/Crawl の証跡表示と Traffic の詳細表示）
BUILTIN_SCREEN_VIEWERS = ("evidence", "traffic")
DEFAULT_SCOPES = ("portal", "scan", "inspection", "admin")
DEFAULT_MODES = ("normal", "agent", "hybrid")
DEFAULT_RUNTIME_PROFILES = {
    "minimal": {"label": "Minimal", "description": "低コストの最小実行プロファイル"},
    "standard": {"label": "Standard", "description": "通常の実行プロファイル"},
    "experimental": {"label": "Experimental", "description": "明示的に有効化した実験プロファイル"},
}
_SENSITIVE_PARTS = (
    "authorization", "cookie", "token", "secret", "password", "api_key",
    "credential", "session", "csrf", "xsrf", "private_key",
)


def _is_sensitive(key: str) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in _SENSITIVE_PARTS)


def _redact(value: Any, key: str = "") -> Any:
    if key and _is_sensitive(key):
        return "[redacted]"
    if isinstance(value, Mapping):
        return {str(k): _redact(v, str(k)) for k, v in value.items() if not str(k).startswith("_")}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    return value


def _skill_metadata(skills: Any) -> list[dict[str, Any]]:
    if skills is None:
        return []
    if hasattr(skills, "_skills"):
        skills = getattr(skills, "_skills").values()
    elif isinstance(skills, Mapping):
        skills = skills.values()
    elif isinstance(skills, (str, bytes)):
        return []
    try:
        items = list(skills)
    except TypeError:
        items = [skills]
    result: list[dict[str, Any]] = []
    for item in items:
        if hasattr(item, "metadata"):
            item = item.metadata
        if isinstance(item, Mapping):
            raw = dict(item)
        else:
            raw = {
                name: getattr(item, name)
                for name in (
                    "name", "version", "schema_version", "supported_roles",
                    "supported_checks", "suggested_tools", "description",
                )
                if hasattr(item, name)
            }
        if not raw.get("name"):
            continue
        result.append(_redact({
            "name": str(raw["name"]),
            "version": str(raw.get("version", "1")),
            "schema_version": str(raw.get("schema_version", "1")),
            "supported_roles": list(raw.get("supported_roles", ()) or ()),
            "supported_checks": list(raw.get("supported_checks", ()) or ()),
            "suggested_tools": list(raw.get("suggested_tools", ()) or ()),
            "description": str(raw.get("description", "")),
        }))
    return sorted(result, key=lambda item: (item["name"], item["version"]))


def build_ui_capability_manifest(
    registry: Any | None = None,
    *,
    agent_skills: Any | None = None,
    runtime_profiles: Mapping[str, Mapping[str, Any]] | None = None,
    scopes: Iterable[str] = DEFAULT_SCOPES,
    modes: Iterable[str] = DEFAULT_MODES,
    check_catalog_version: str | None = None,
) -> dict[str, Any]:
    """Build a JSON-safe UI projection without adding backend capability truth."""
    if registry is None:
        from .plugin_sdk import PluginRegistry
        registry = PluginRegistry()
        registry.register_builtin_scanners()
        registry.register_builtin_agent_tools()

    exported = registry.export_ui_metadata() if hasattr(registry, "export_ui_metadata") else []
    plugins = [_redact(copy.deepcopy(item)) for item in exported if isinstance(item, Mapping)]
    plugin_by_id = {item.get("id"): item for item in plugins if item.get("id")}
    if hasattr(registry, "list"):
        for item in registry.list():
            plugin_id = getattr(getattr(item, "manifest", None), "plugin_id", "")
            if plugin_id not in plugin_by_id:
                continue
            manifest = item.manifest
            plugin_by_id[plugin_id]["version"] = str(getattr(manifest, "version", ""))
            plugin_by_id[plugin_id]["evidence_types"] = list(getattr(manifest, "evidence_types", ()) or ())
            plugin_by_id[plugin_id]["event_types"] = list(getattr(manifest, "event_types", ()) or ())

    if check_catalog_version is None:
        try:
            from .check_catalog import catalog_version
            check_catalog_version = catalog_version()
        except Exception:
            check_catalog_version = None

    profiles = copy.deepcopy(runtime_profiles or DEFAULT_RUNTIME_PROFILES)
    from .workspace_model import build_workspace_descriptor

    return {
        "api_version": UI_REGISTRY_API_VERSION,
        "manifest_kind": UI_REGISTRY_KIND,
        "source": {
            "plugin_sdk_api_version": getattr(__import__("wscan.plugin_sdk", fromlist=["PLUGIN_SDK_API_VERSION"]),
                                               "PLUGIN_SDK_API_VERSION", ""),
            "check_catalog_version": check_catalog_version,
        },
        "evidence_types": list(BUILTIN_EVIDENCE_TYPES),
        "viewers": list(BUILTIN_SCREEN_VIEWERS),
        "plugins": plugins,
        "agent_skills": _skill_metadata(agent_skills),
        "runtime_profiles": _redact(profiles),
        "workspace_scopes": list(dict.fromkeys(str(item) for item in scopes)),
        "modes": list(dict.fromkeys(str(item) for item in modes)),
        "workspace": _redact(build_workspace_descriptor()),
        "redaction": {"sensitive_fields": list(_SENSITIVE_PARTS), "replacement": "[redacted]"},
    }


__all__ = ["build_ui_capability_manifest", "UI_REGISTRY_API_VERSION", "UI_REGISTRY_KIND"]
