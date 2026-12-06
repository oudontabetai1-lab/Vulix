"""Safe contract tests for the UI feature and evidence viewer registry."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

from wscan.plugin_sdk import PluginKind, PluginManifest, PluginRegistry, PLUGIN_SDK_API_VERSION
from wscan.ui_registry import build_ui_capability_manifest
from wscan.monitor import MonitorServer
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_JS = ROOT / "templates/ui/feature-viewer-registry.js"


def _node(script: str):
    node = shutil.which("node")
    if not node:
        raise AssertionError("Node.js is required for UI unit tests")
    result = subprocess.run(["node", "-"], input=script, text=True, capture_output=True, cwd=ROOT, check=True)
    return json.loads(result.stdout)


def _dom_script(body: str) -> str:
    return f"""
const fs = require('fs');
class Element {{
  constructor(tag) {{ this.tagName = tag; this.children = []; this.nodeType = 1; this.className = ''; this._text = ''; }}
  appendChild(item) {{ this.children.push(item); return item; }}
  append(...items) {{ items.forEach(item => this.appendChild(item)); }}
  set textContent(value) {{ this._text = String(value); this.children = []; }}
  get textContent() {{ return this._text + this.children.map(item => item.textContent).join(''); }}
}}
global.document = {{ createElement: tag => new Element(tag) }};
const R = require('./templates/ui/feature-viewer-registry.js');
{body}
"""


def _manifest(registry=None):
    return build_ui_capability_manifest(registry or PluginRegistry(), agent_skills=[
        {"name": "safe-skill", "version": "2", "description": "safe", "body": "do not export"}
    ])


def test_python_projection_uses_plugin_export_and_redacts_secrets():
    registry = PluginRegistry()
    registry.register(PluginManifest(
        plugin_id="custom.viewer", kind=PluginKind.AGENT_TOOL, api_version=PLUGIN_SDK_API_VERSION,
        version="2", entrypoint="tests.handler", evidence_types=("custom",),
        ui_metadata={"title": "Custom", "description": "safe", "api_key": "do-not-export"},
    ), lambda args, **kwargs: {})
    manifest = _manifest(registry)
    plugin = next(item for item in manifest["plugins"] if item["id"] == "custom.viewer")
    assert plugin["version"] == "2"
    assert plugin["evidence_types"] == ["custom"]
    assert "entrypoint" not in plugin
    assert "do-not-export" not in json.dumps(manifest)
    assert manifest["api_version"] == "1.0"


def test_python_projection_includes_builtin_types_profiles_and_skills():
    manifest = _manifest()
    assert manifest["evidence_types"] == ["http", "json", "dom", "screenshot", "timeline"]
    assert "standard" in manifest["runtime_profiles"]
    assert manifest["agent_skills"][0]["name"] == "safe-skill"
    assert "body" not in manifest["agent_skills"][0]


def test_monitor_exposes_read_only_projection_endpoint():
    response = TestClient(MonitorServer().app).get("/api/ui/feature-viewer-registry")
    assert response.status_code == 200
    data = response.json()
    assert data["manifest_kind"] == "ui_feature_viewer_registry"
    assert data["api_version"] == "1.0"


def test_custom_evidence_viewer_renders_without_core_view_changes():
    result = _node(_dom_script("""
const registry = new R.EvidenceViewerRegistry();
registry.register('custom', value => {
  const el = document.createElement('p');
  el.textContent = value.message;
  return el;
});
console.log(JSON.stringify(registry.render('custom', {message: '<script>literal</script>'}).textContent));
"""))
    assert result == "<script>literal</script>"


def test_builtin_viewers_render_xss_payload_as_literal_text():
    result = _node(_dom_script("""
const registry = new R.EvidenceViewerRegistry();
const outputs = ['http', 'json', 'dom', 'screenshot'].map(type =>
  registry.render(type, {url: '<img onerror=alert(1)>', text: '<script>alert(1)</script>', body: '<b>literal</b>'}).textContent
);
console.log(JSON.stringify(outputs));
"""))
    assert all("<script>" in item or "<img" in item or "<b>" in item for item in result)


def test_unknown_evidence_falls_back_without_throwing():
    result = _node(_dom_script("""
const registry = new R.EvidenceViewerRegistry();
console.log(JSON.stringify(registry.render('future', {value: '<script>x</script>'}).textContent));
"""))
    assert "Unknown evidence:future" in result
    assert "<script>x</script>" in result


def test_sensitive_fields_are_redacted_in_viewer_and_fallback():
    result = _node(_dom_script("""
const registry = new R.EvidenceViewerRegistry();
const input = {authorization: 'Bearer secret', cookie: 'sid=secret', api_key: 'secret', password: 'secret', token: 'secret'};
console.log(JSON.stringify([registry.render('http', input).textContent, registry.render('missing', input).textContent]));
"""))
    assert all("secret" not in item for item in result)
    assert all("[redacted]" in item for item in result)


def test_malformed_event_and_finding_use_safe_fallback():
    result = _node(_dom_script("""
const registry = new R.EvidenceViewerRegistry();
console.log(JSON.stringify([
  registry.renderEvent(null).textContent,
  registry.renderFinding({type: 'unknown', evidence: null}).textContent
]));
"""))
    assert all("Unknown" in item for item in result)


def test_capability_gating_preserves_unsupported_and_permission_reasons():
    result = _node(_dom_script("""
const manifest = {capabilities: {
  denied: {available: true, permission_denied: true, reason: 'Policy denied'},
  agentOnly: {available: true, applicable_modes: ['agent']},
  absent: {available: true}
}};
console.log(JSON.stringify([
  R.gateCapability(manifest, 'denied', {mode: 'normal', scope: 'portal'}),
  R.gateCapability(manifest, 'agentOnly', {mode: 'normal', scope: 'portal'}),
  R.gateCapability(manifest, 'missing')
]));
"""))
    assert result[0]["enabled"] is False and result[0]["state"] == "blocked"
    assert result[1]["enabled"] is False and result[1]["state"] == "unsupported"
    assert result[2]["enabled"] is False and result[2]["state"] == "unsupported"


def test_agent_runtime_defaults_standard_and_separates_hypothesis():
    result = _node(_dom_script("""
const runtime = R.projectAgentRuntime({
  role: 'reviewer', work_item: 'inspect',
  skills: [{name: 'denied', permission_denied: true, reason: 'Policy denied'}],
  budget: {steps: 2, token: 10}, findings: [
    {title: 'guess', status: 'candidate'},
    {title: 'confirmed', verification_state: 'reproduced'}
  ]
});
console.log(JSON.stringify(runtime));
"""))
    assert result["profile"] == "standard"
    assert result["skills"][0]["display_status"] == "unavailable"
    assert [item["evidence_class"] for item in result["findings"]] == ["hypothesis", "confirmed_finding"]


def test_experimental_profile_is_opt_in_and_budget_is_preserved():
    result = _node(_dom_script("""
console.log(JSON.stringify(R.projectAgentRuntime({profile: 'experimental', budget: {steps: 3, requests: 4}})));
"""))
    assert result["profile"] == "experimental"
    assert result["budget"] == {"steps": 3, "requests": 4}


def test_check_description_and_runtime_availability_are_separate():
    result = _node(_dom_script("""
const catalog = {catalog_version: '1.0.0', checks: {sqli: {
  ja: {title: 'SQL injection'}, en: {title: 'SQL injection EN'}
}}};
console.log(JSON.stringify([
  R.resolveCheck('sqli', catalog, {sqli: {state: 'partial', reason: 'limited'}}, 'ja'),
  R.resolveCheck('sqli', catalog, {sqli: {state: 'supported'}}, 'en'),
  R.resolveCheck('future', catalog, {}, 'en')
]));
"""))
    assert result[0]["description"]["title"] == "SQL injection"
    assert result[0]["runtime"]["state"] == "partial"
    assert result[1]["description"]["title"] == "SQL injection EN"
    assert result[2]["runtime"]["state"] == "unsupported"


def test_empty_check_selection_is_explicitly_rejected():
    result = _node(_dom_script("""
console.log(JSON.stringify([R.validateSelectedChecks([]), R.validateSelectedChecks(['sqli', 'sqli'])]));
"""))
    assert result[0]["valid"] is False
    assert "at least one" in result[0]["error"]
    assert result[1] == {"valid": True, "checks": ["sqli"]}


def test_registry_exports_versioned_api_and_builtin_types():
    result = _node(_dom_script("""
console.log(JSON.stringify({version: R.REGISTRY_API_VERSION, types: R.BUILTIN_EVIDENCE_TYPES}));
"""))
    assert result == {"version": "1.0", "types": ["http", "json", "dom", "screenshot", "timeline"]}


def test_registry_source_uses_dom_text_and_no_dynamic_markup():
    source = REGISTRY_JS.read_text(encoding="utf-8")
    assert "innerHTML" not in source
    assert "outerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert "textContent" in source
