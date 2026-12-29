"""Tests for dynamic scanner check enumeration in /app Setup view.

Verifies:
1. Dynamic enumeration matches backend SCANNERS registry keys (currently 41, avoiding hardcoding).
2. Dynamic scanner injection is reflected in UI without UI code changes.
3. Carrier support status determination (supported, partial, unsupported) and prerequisite badges.
4. Selected-check payload parity across Normal, Hybrid, and Agent modes.
5. Zero-check validation behavior across modes (Normal and Hybrid blocked; Agent allowed).
6. Malformed/unavailable manifest visibility and start-scan gating.
7. User check selection preservation across mode transitions.
"""

import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from wscan.capability_manifest import build_capability_manifest
from wscan.scanners import SCANNERS
from wscan.scanners.base import BaseScanner
from wscan.settings_schema import build_settings_schema

ROOT = Path(__file__).resolve().parent.parent


def _run_node(script: str) -> dict:
    """Run JS script passed via stdin to Node.js and return parsed JSON."""
    proc = subprocess.run(
        ["node", "-"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(proc.stdout)


def test_registry_dynamic_enumeration_matches_backend_scanners_without_hardcoding():
    """Verify that renderSettingsSchemaForm dynamically enumerates all registry scanners without drift."""
    manifest = build_capability_manifest()
    registry_keys = sorted(SCANNERS.keys())
    assert manifest["scanner_count"] == len(registry_keys)
    assert manifest["scanner_ids"] == registry_keys

    script = f"""
const {{ renderSettingsSchemaForm }} = require('./templates/ui/setup-module.js');

function makeElement(tag) {{
  const children = [];
  const attrs = {{}};
  const listeners = {{}};
  const classes = new Set();
  return {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    replaceChildren(...c) {{ children.length = 0; children.push(...c); }},
    addEventListener(evt, fn) {{
      listeners[evt] = listeners[evt] || [];
      listeners[evt].push(fn);
    }},
    dispatch(evt, data) {{
      (listeners[evt] || []).forEach(fn => fn(Object.assign({{ preventDefault() {{}} }}, data)));
    }},
    focus() {{ this._focused = true; }},
    classList: {{
      add(c) {{ classes.add(c); }},
      remove(c) {{ classes.delete(c); }},
      contains(c) {{ return classes.has(c); }},
    }},
    querySelector(sel) {{
      if (sel === 'input[type=checkbox]') {{
        return children.find(c => c.tagName === 'label')?.children?.find(ch => ch.tagName === 'input') || null;
      }}
      return null;
    }},
    querySelectorAll(sel) {{
      return [];
    }},
  }};
}}

const mockDoc = {{
  createElement: makeElement,
}};

const container = makeElement('div');
const field = {{
  key: 'checks',
  type: 'list[string]',
  label: '検査項目',
  default: ['sqli', 'xss', 'os'],
}};

const manifest = {json.dumps(manifest)};
const fieldMap = {{}};

renderSettingsSchemaForm(container, [field], {{
  document: mockDoc,
  currentMode: 'normal',
  fieldMap: fieldMap,
  fieldWrappers: [],
  capabilityManifest: manifest,
}});

const checkList = fieldMap['checks'];
const renderedCheckIds = checkList.children
  .filter(c => c.dataset && c.dataset.checkId)
  .map(c => c.dataset.checkId);

console.log(JSON.stringify({{
  count: renderedCheckIds.length,
  ids: renderedCheckIds,
}}));
"""
    res = _run_node(script)
    assert res["count"] == len(registry_keys)
    assert res["ids"] == registry_keys


def test_dynamic_scanner_injection_reflected_in_ui_without_ui_code_change():
    """Verify that adding a new scanner class to SCANNERS dynamically reflects in UI."""
    class DummyDynamicScanner(BaseScanner):
        CHECK_TYPE = "dummy_dynamic_scanner_test"
        SEVERITY = "info"

    with patch.dict(SCANNERS, {DummyDynamicScanner.CHECK_TYPE: DummyDynamicScanner}):
        manifest = build_capability_manifest()
        assert "dummy_dynamic_scanner_test" in manifest["scanner_ids"]

        script = f"""
const {{ renderSettingsSchemaForm }} = require('./templates/ui/setup-module.js');

function makeElement(tag) {{
  const children = [];
  const attrs = {{}};
  const listeners = {{}};
  return {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    addEventListener() {{}},
    classList: {{ add() {{}}, remove() {{}}, contains() {{ return false; }} }},
    querySelector() {{ return null; }},
    querySelectorAll() {{ return []; }},
  }};
}}

const mockDoc = {{ createElement: makeElement }};
const container = makeElement('div');
const field = {{ key: 'checks', type: 'list[string]', default: ['sqli'] }};
const manifest = {json.dumps(manifest)};
const fieldMap = {{}};

renderSettingsSchemaForm(container, [field], {{
  document: mockDoc,
  currentMode: 'normal',
  fieldMap: fieldMap,
  fieldWrappers: [],
  capabilityManifest: manifest,
}});

const renderedCheckIds = fieldMap['checks'].children
  .filter(c => c.dataset && c.dataset.checkId)
  .map(c => c.dataset.checkId);

console.log(JSON.stringify({{
  hasDynamic: renderedCheckIds.includes('dummy_dynamic_scanner_test'),
  count: renderedCheckIds.length,
}}));
"""
        res = _run_node(script)
        assert res["hasDynamic"] is True
        assert res["count"] == len(SCANNERS)


def test_get_scanner_support_info_pure_helper():
    """Verify carrier support resolution for supported, partial, and unsupported scanners."""
    script = """
const { getScannerSupportInfo } = require('./templates/ui/setup-module.js');

const pageOnly = {
  has_page_level: true,
  declared_carriers: {},
};

const fullCarriers = {
  has_page_level: false,
  declared_carriers: {
    url_param: { carrier: 'url_param', state: 'supported' },
    form_body: { carrier: 'form_body', state: 'supported' },
  },
};

const partialCarriers = {
  has_page_level: false,
  declared_carriers: {
    url_param: { carrier: 'url_param', state: 'supported' },
    json_body: { carrier: 'json_body', state: 'planned' },
  },
};

const unsupportedCarriers = {
  has_page_level: false,
  declared_carriers: {
    url_param: { carrier: 'url_param', state: 'unsupported' },
  },
};

console.log(JSON.stringify({
  page: getScannerSupportInfo(pageOnly),
  full: getScannerSupportInfo(fullCarriers),
  partial: getScannerSupportInfo(partialCarriers),
  unsupported: getScannerSupportInfo(unsupportedCarriers),
  nullCase: getScannerSupportInfo(null),
}));
"""
    res = _run_node(script)
    assert res["page"]["state"] == "supported"
    assert res["page"]["badgeClass"] == "setup-status-pass"
    assert res["page"]["label"] == "対応"

    assert res["full"]["state"] == "supported"
    assert res["full"]["badgeClass"] == "setup-status-pass"

    assert res["partial"]["state"] == "partial"
    assert res["partial"]["badgeClass"] == "setup-status-warning"
    assert res["partial"]["label"] == "一部対応"

    assert res["unsupported"]["state"] == "unsupported"
    assert res["unsupported"]["badgeClass"] == "setup-status-not-applicable"
    assert res["unsupported"]["label"] == "非対応"

    assert res["nullCase"]["state"] == "unsupported"


def test_payload_parity_and_no_silent_default_on_zero_checks():
    """Verify buildScanPayload parity: selected checks preserved, zero checks produces empty array."""
    script = """
const { buildScanPayload } = require('./templates/ui/setup-module.js');

function makeElement(tag) {
  return {
    tagName: tag,
    value: '',
    checked: false,
    dataset: {},
    getAttribute() { return null; },
  };
}

// Normal mode with specific checks
const normalPayload = buildScanPayload('normal', {
  values: {
    url: 'https://example.com/target',
    checks: ['sqli', 'csrf', 'ssrf'],
  },
});

// Normal mode with explicit zero checks
const zeroNormalPayload = buildScanPayload('normal', {
  values: {
    url: 'https://example.com/target',
    checks: [],
  },
});

// Hybrid mode with specific checks
const hybridPayload = buildScanPayload('hybrid', {
  values: {
    url: 'https://example.com/target',
    checks: ['nosql', 'xxe'],
  },
});

// Hybrid mode with explicit zero checks
const zeroHybridPayload = buildScanPayload('hybrid', {
  values: {
    url: 'https://example.com/target',
    checks: [],
  },
});

// Agent mode with zero deterministic checks
const agentZeroDetPayload = buildScanPayload('agent', {
  values: {
    url: 'https://example.com/target',
    checks: [],
  },
});

console.log(JSON.stringify({
  normalChecks: normalPayload.checks,
  zeroNormalChecks: zeroNormalPayload.checks,
  hybridChecks: hybridPayload.checks,
  zeroHybridChecks: zeroHybridPayload.checks,
  agentChecks: agentZeroDetPayload.checks,
}));
"""
    res = _run_node(script)
    assert res["normalChecks"] == ["sqli", "csrf", "ssrf"]
    assert res["zeroNormalChecks"] == []  # Removed silent default fallback!
    assert res["hybridChecks"] == ["nosql", "xxe"]
    assert res["zeroHybridChecks"] == []  # Removed silent default fallback!
    # Agent も空選択を既定へ戻さず、空のまま送る（開始前の検証で拒否される）
    assert res["agentChecks"] == []


def test_zero_checks_validation_and_mode_applicability_in_ui():
    """Verify that zero checks blocks scan start in all three modes."""
    manifest = build_capability_manifest()
    schema = build_settings_schema()

    script = f"""
const {{ renderSetupView }} = require('./templates/ui/setup-module.js');

const elementsById = {{}};
const allCheckboxes = [];

function makeElement(tag) {{
  const children = [];
  const attrs = {{}};
  const listeners = {{}};
  const classes = new Set();
  const el = {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    replaceChildren(...c) {{ children.length = 0; children.push(...c); }},
    addEventListener(evt, fn) {{
      listeners[evt] = listeners[evt] || [];
      listeners[evt].push(fn);
    }},
    dispatch(evt, data) {{
      (listeners[evt] || []).forEach(fn => fn(Object.assign({{ preventDefault() {{}} }}, data)));
    }},
    focus() {{ this._focused = true; }},
    classList: {{
      add(c) {{ classes.add(c); }},
      remove(c) {{ classes.delete(c); }},
      toggle(c, force) {{
        if (force === undefined) force = !classes.has(c);
        if (force) classes.add(c);
        else classes.delete(c);
      }},
      contains(c) {{ return classes.has(c); }},
    }},
    querySelector(sel) {{
      if (sel === 'input[type=checkbox]') {{
        return children.find(c => c.tagName === 'label')?.children?.find(ch => ch.tagName === 'input') || null;
      }}
      if (sel === '.setup-check-gated-badge') {{
        return children.find(c => c.className && c.className.includes('setup-check-gated-badge')) || null;
      }}
      return null;
    }},
    querySelectorAll(sel) {{
      if (sel.includes('input[type=checkbox][data-check]')) {{
        return allCheckboxes;
      }}
      if (sel.includes('.setup-check-item')) {{
        return elementsById['setupChecks'] ? elementsById['setupChecks'].children.filter(c => c.className && c.className.includes('setup-check-item')) : [];
      }}
      return [];
    }},
  }};
  return el;
}}

const mockDoc = {{
  createElement: (tag) => {{
    const el = makeElement(tag);
    return el;
  }},
  getElementById: (id) => elementsById[id] || null,
  querySelectorAll: (sel) => {{
    if (sel.includes('input[type=checkbox][data-check]')) return allCheckboxes;
    if (sel.includes('.setup-check-item')) {{
      return elementsById['setupChecks'] ? elementsById['setupChecks'].children.filter(c => c.className && c.className.includes('setup-check-item')) : [];
    }}
    return [];
  }},
}};

const container = makeElement('div');
const manifest = {json.dumps(manifest)};
const schema = {json.dumps(schema)};

let startedPayload = null;
const view = renderSetupView(container, schema, {{
  document: mockDoc,
  capabilityManifest: manifest,
  onStartScan: (p) => {{ startedPayload = p; }},
}});

// Wire elements into elementsById by id attribute
function indexElements(node) {{
  const id = node.getAttribute('id') || node.id;
  if (id) elementsById[id] = node;
  if (node.tagName === 'input' && (node.type === 'checkbox' || node.getAttribute('type') === 'checkbox') && node.dataset && node.dataset.check) {{
    allCheckboxes.push(node);
  }}
  (node.children || []).forEach(indexElements);
}}
indexElements(container);

// Set valid URL
const urlInput = elementsById['cfgInputUrl'];
urlInput.value = 'https://example.com/test';

// Uncheck all checkboxes to simulate zero checks
allCheckboxes.forEach(cb => {{ cb.checked = false; }});

const startBtn = elementsById['setupStartScanBtn'];
const checksError = elementsById['setupChecksError'];
const checksList = elementsById['setupChecks'];

// 1. In Normal mode, zero checks should block
startedPayload = null;
startBtn.dispatch('click');
const normalBlocked = startedPayload === null;
const normalError = checksError.textContent;
const normalAriaInvalid = checksList.getAttribute('aria-invalid');

// 2. Switch to Hybrid mode, zero checks should also block
view.applyMode('hybrid');
startedPayload = null;
startBtn.dispatch('click');
const hybridBlocked = startedPayload === null;
const hybridError = checksError.textContent;

// 3. Switch to Agent mode, zero selected checks should also block (3 モード共通)
view.applyMode('agent');
startedPayload = null;
startBtn.dispatch('click');
const agentBlocked = startedPayload === null;
const agentError = checksError.textContent;

console.log(JSON.stringify({{
  normalBlocked,
  normalError,
  normalAriaInvalid,
  hybridBlocked,
  hybridError,
  agentBlocked,
  agentError,
}}));
"""
    res = _run_node(script)
    assert res["normalBlocked"] is True
    assert "検査項目を1つ以上選択してください" in res["normalError"]
    assert res["normalAriaInvalid"] == "true"

    assert res["hybridBlocked"] is True
    assert "検査項目を1つ以上選択してください" in res["hybridError"]

    assert res["agentBlocked"] is True
    assert "検査項目を1つ以上選択してください" in res["agentError"]


def test_unavailable_manifest_shows_accessible_alert_and_blocks_normal_scan():
    """Verify that unavailable/malformed manifest displays accessible alert and gates start scan."""
    schema = build_settings_schema()
    malformed_manifest = {
        "schema_version": "0.0.1",  # Invalid version
        "manifest_kind": "wrong_kind",
    }

    script = f"""
const {{ renderSetupView }} = require('./templates/ui/setup-module.js');

const elementsById = {{}};
function makeElement(tag) {{
  const children = [];
  const attrs = {{}};
  const listeners = {{}};
  const el = {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    addEventListener(evt, fn) {{
      listeners[evt] = listeners[evt] || [];
      listeners[evt].push(fn);
    }},
    dispatch(evt, data) {{
      (listeners[evt] || []).forEach(fn => fn(Object.assign({{ preventDefault() {{}} }}, data)));
    }},
    focus() {{ this._focused = true; }},
    classList: {{ add() {{}}, remove() {{}}, toggle() {{}}, contains() {{ return false; }} }},
    querySelector() {{ return null; }},
    querySelectorAll() {{ return []; }},
  }};
  return el;
}}

const mockDoc = {{
  createElement: makeElement,
  getElementById: (id) => elementsById[id] || null,
  querySelectorAll: () => [],
}};

const container = makeElement('div');
const schema = {json.dumps(schema)};
const malformedManifest = {json.dumps(malformed_manifest)};

let startedPayload = null;
const view = renderSetupView(container, schema, {{
  document: mockDoc,
  capabilityManifest: malformedManifest,
  onStartScan: (p) => {{ startedPayload = p; }},
}});

function indexElements(node) {{
  const id = node.getAttribute('id') || node.id;
  if (id) elementsById[id] = node;
  (node.children || []).forEach(indexElements);
}}
indexElements(container);

const urlInput = elementsById['cfgInputUrl'];
if (urlInput) urlInput.value = 'https://example.com/test';

const startBtn = elementsById['setupStartScanBtn'];
const checksError = elementsById['setupChecksError'];

startBtn.dispatch('click');
const blocked = startedPayload === null;
const errorText = checksError ? checksError.textContent : '';

console.log(JSON.stringify({{
  blocked,
  errorText,
}}));
"""
    res = _run_node(script)
    assert res["blocked"] is True
    assert "機能マニフェストが利用できないため" in res["errorText"]


def test_mode_switching_preserves_user_selections():
    """Verify that toggling between Normal, Agent, and Normal preserves user check selections."""
    manifest = build_capability_manifest()
    schema = build_settings_schema()

    script = f"""
const {{ renderSetupView }} = require('./templates/ui/setup-module.js');

const elementsById = {{}};
const allCheckboxes = [];

function makeElement(tag) {{
  const children = [];
  const attrs = {{}};
  const listeners = {{}};
  const classes = new Set();
  const el = {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    replaceChildren(...c) {{ children.length = 0; children.push(...c); }},
    addEventListener(evt, fn) {{
      listeners[evt] = listeners[evt] || [];
      listeners[evt].push(fn);
    }},
    dispatch(evt, data) {{
      (listeners[evt] || []).forEach(fn => fn(Object.assign({{ preventDefault() {{}} }}, data)));
    }},
    classList: {{
      add(c) {{ classes.add(c); }},
      remove(c) {{ classes.delete(c); }},
      toggle(c, force) {{
        if (force === undefined) force = !classes.has(c);
        if (force) classes.add(c);
        else classes.delete(c);
      }},
      contains(c) {{ return classes.has(c); }},
    }},
    querySelector(sel) {{
      if (sel === 'input[type=checkbox]') {{
        return children.find(c => c.tagName === 'label')?.children?.find(ch => ch.tagName === 'input') || null;
      }}
      if (sel === '.setup-check-gated-badge') {{
        return children.find(c => c.className && c.className.includes('setup-check-gated-badge')) || null;
      }}
      return null;
    }},
    querySelectorAll(sel) {{
      if (sel.includes('input[type=checkbox][data-check]')) return allCheckboxes;
      if (sel.includes('.setup-check-item')) {{
        return elementsById['setupChecks'] ? elementsById['setupChecks'].children.filter(c => c.className && c.className.includes('setup-check-item')) : [];
      }}
      return [];
    }},
  }};
  return el;
}}

const mockDoc = {{
  createElement: makeElement,
  getElementById: (id) => elementsById[id] || null,
  querySelectorAll: (sel) => {{
    if (sel.includes('input[type=checkbox][data-check]')) return allCheckboxes;
    if (sel.includes('.setup-check-item')) {{
      return elementsById['setupChecks'] ? elementsById['setupChecks'].children.filter(c => c.className && c.className.includes('setup-check-item')) : [];
    }}
    return [];
  }},
}};

const container = makeElement('div');
const manifest = {json.dumps(manifest)};
const schema = {json.dumps(schema)};

const view = renderSetupView(container, schema, {{
  document: mockDoc,
  capabilityManifest: manifest,
}});

function indexElements(node) {{
  const id = node.getAttribute('id') || node.id;
  if (id) elementsById[id] = node;
  if (node.tagName === 'input' && (node.type === 'checkbox' || node.getAttribute('type') === 'checkbox') && node.dataset && node.dataset.check) {{
    allCheckboxes.push(node);
  }}
  (node.children || []).forEach(indexElements);
}}
indexElements(container);

// Select specific checks: only 'nosql' and 'cors'
allCheckboxes.forEach(cb => {{
  cb.checked = (cb.dataset.check === 'nosql' || cb.dataset.check === 'cors');
}});

// 1. Initial Normal checked
const initialChecked = allCheckboxes.filter(cb => cb.checked).map(cb => cb.dataset.check);

// 2. Switch to Agent mode (deterministic checks get disabled/gated)
view.applyMode('agent');
const agentDisabled = allCheckboxes.find(cb => cb.dataset.check === 'cors')?.disabled;
const agentChecked = allCheckboxes.filter(cb => cb.checked).map(cb => cb.dataset.check);

// 3. Switch back to Normal mode (deterministic checks re-enabled, selections retained)
view.applyMode('normal');
const normalRestoredDisabled = allCheckboxes.find(cb => cb.dataset.check === 'cors')?.disabled;
const normalRestoredChecked = allCheckboxes.filter(cb => cb.checked).map(cb => cb.dataset.check);

console.log(JSON.stringify({{
  initialChecked,
  agentDisabled,
  agentChecked,
  normalRestoredDisabled,
  normalRestoredChecked,
}}));
"""
    res = _run_node(script)
    assert set(res["initialChecked"]) == {"nosql", "cors"}
    assert res["agentDisabled"] is True
    assert set(res["agentChecked"]) == {"nosql", "cors"}
    assert res["normalRestoredDisabled"] is False
    assert set(res["normalRestoredChecked"]) == {"nosql", "cors"}


def test_multilayer_check_id_set_equality_gate():
    """Verify exact equality of check ID sets across all backend and UI layers without hardcoding counts."""
    import re
    import wscan.check_catalog as check_catalog

    expected_set = set(SCANNERS.keys())
    assert len(expected_set) > 0

    manifest = build_capability_manifest()
    manifest_ids = set(manifest["scanner_ids"])
    assert manifest_ids == expected_set

    catalog_ids = {check_id for check_id, _ in check_catalog.list_checks()}
    assert catalog_ids == expected_set

    dashboard_html = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
    render_check_groups_fn = re.search(
        r"function renderCheckGroups\([^)]*\) \{.*?^\}",
        dashboard_html,
        re.S | re.M,
    ).group()

    script = f"""
const VulixCapabilityReader = require('./templates/ui/capability-reader.js');
const {{ renderSettingsSchemaForm }} = require('./templates/ui/setup-module.js');

const manifest = {json.dumps(manifest)};
// KNOWN_GROUP_MAPPING getter は manifest の category を合成するため、静的フォールバック表の
// 欠落を検出できるよう manifest を設定する前に読む（設定後に読むと恒真になる）。
const knownLabelKeys = Object.keys(VulixCapabilityReader.KNOWN_LABELS);
const knownGroupKeys = Object.keys(VulixCapabilityReader.KNOWN_GROUP_MAPPING);
VulixCapabilityReader.defaultReader.manifest = manifest;
VulixCapabilityReader.defaultReader.status = 'ready';

// 1. /app renderSettingsSchemaForm
function makeAppElement(tag) {{
  const children = [];
  const attrs = {{}};
  return {{
    tagName: tag,
    children: children,
    hidden: false,
    className: '',
    value: '',
    dataset: {{}},
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] !== undefined ? attrs[k] : null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); c.parentNode = this; }},
    addEventListener() {{}},
    classList: {{ add() {{}}, remove() {{}}, contains() {{ return false; }} }},
    querySelector() {{ return null; }},
    querySelectorAll() {{ return []; }},
  }};
}}
const appContainer = makeAppElement('div');
const fieldMap = {{}};
renderSettingsSchemaForm(appContainer, [{{
  key: 'checks',
  type: 'list[string]',
  label: '検査項目',
  default: ['sqli', 'xss', 'os'],
}}], {{
  document: {{ createElement: makeAppElement }},
  currentMode: 'normal',
  fieldMap: fieldMap,
  fieldWrappers: [],
  capabilityManifest: manifest,
}});
const appRenderedIds = fieldMap['checks'].children
  .filter(c => c.dataset && c.dataset.checkId)
  .map(c => c.dataset.checkId);

// 2. Legacy UI renderCheckGroups + VulixCapabilityReader.getGroupedScanners
let currentScanMode = 'normal';
function escapeHtml(s) {{ return String(s); }}
const groupEls = {{}};
['injection', 'xss', 'access', 'header', 'proto', 'file'].forEach(g => {{
  groupEls['checkGroup-' + g] = {{
    children: [],
    _innerHTML: '',
    set innerHTML(v) {{
      this._innerHTML = v;
      if (v === '') this.children = [];
    }},
    get innerHTML() {{ return this._innerHTML; }},
    appendChild(c) {{ this.children.push(c); }},
  }};
}});
global.document = {{
  querySelectorAll: () => [],
  getElementById: (id) => groupEls[id] || null,
  createElement: (tag) => ({{
    tagName: tag,
    className: '',
    dataset: {{}},
    style: {{}},
    classList: {{ add() {{}}, remove() {{}}, toggle() {{}}, contains() {{ return false; }} }},
  }}),
}};
global.VulixCapabilityReader = VulixCapabilityReader;

{render_check_groups_fn}

const grouped = VulixCapabilityReader.getGroupedScanners('normal');
renderCheckGroups(grouped, 'normal');
const legacyRenderedIds = [];
Object.values(groupEls).forEach(el => {{
  el.children.forEach(ch => {{
    if (ch.dataset && ch.dataset.check) {{
      legacyRenderedIds.push(ch.dataset.check);
    }}
  }});
}});

console.log(JSON.stringify({{
  knownLabelKeys,
  knownGroupKeys,
  appRenderedIds,
  legacyRenderedIds,
}}));
"""
    res = _run_node(script)
    assert set(res["knownLabelKeys"]) == expected_set
    assert set(res["knownGroupKeys"]) == expected_set
    assert set(res["appRenderedIds"]) == expected_set
    assert len(res["appRenderedIds"]) == len(expected_set)
    assert set(res["legacyRenderedIds"]) == expected_set
    assert len(res["legacyRenderedIds"]) == len(expected_set)


def test_legacy_ui_zero_checks_rejection_and_agent_allowance():
    """Verify Legacy UI submitScanConfig and submitHybridScan block on 0 applicable checks, while submitAgentScan allows 0 deterministic checks."""
    import re

    dashboard_html = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
    fns = []
    for name in [
        "mfaImapFields", "mfaTotpFields", "parseHeaderText",
        "authHeaderFields", "timeWindowFields", "mfaImapPassword",
        "testValueFields", "engineFields",
        "collectRoleModels", "collectAccounts", "collectFlows",
        "submitScanConfig", "submitHybridScan", "submitAgentScan",
    ]:
        m = re.search(r"function " + name + r"\([^)]*\) \{.*?^\}", dashboard_html, re.S | re.M)
        assert m, f"Function {name} not found in dashboard.html"
        fns.append(m.group())
    helpers_js = "\n".join(fns)

    script = f"""
const cfgToggles = {{
  allow_state_changing_probes: false,
  headless: true,
}};
let cfgFlows = [];
let selectedChecksList = [];
let applicabilityFn = () => true;
let alerts = [];
let wsSent = [];
let shownTabs = [];
let savedStorageCount = 0;

const checksTabBtnObj = {{ id: 'checksTabBtn' }};

global.WebSocket = {{ OPEN: 1 }};
global.state = {{
  ws: {{
    readyState: 1,
    send: (msg) => wsSent.push(JSON.parse(msg)),
  }},
}};
global.VulixCapabilityReader = {{
  defaultReader: {{
    isReady: () => true,
    isScannerApplicable: (id, mode, perms) => applicabilityFn(id, mode, perms),
  }},
}};
global.document = {{
  getElementById: (id) => ({{
    value: id === 'cfgInputUrl' ? 'https://example.test' : '',
    style: {{}},
    focus() {{}},
    classList: {{ remove() {{}}, add() {{}} }},
  }}),
  querySelector: (sel) => sel.includes("'checks'") ? checksTabBtnObj : null,
  querySelectorAll: () => [],
}};

function validateTotpReadiness() {{ return true; }}
function getSelectedChecks() {{ return selectedChecksList; }}
function showCfgTab(name, btn) {{ shownTabs.push({{ name, hasBtn: btn === checksTabBtnObj }}); }}
function alert(msg) {{ alerts.push(msg); }}
function _markOwnScan() {{}}
function saveConfigToStorage() {{ savedStorageCount++; }}
const VulixConfirmRisk = {{ checkScan: (config, send) => send(config) }};
function setStatus() {{}}

{helpers_js}

function resetCapture() {{
  alerts = [];
  wsSent = [];
  shownTabs = [];
  savedStorageCount = 0;
}}

// 1. submitScanConfig with 0 selected checks
resetCapture();
selectedChecksList = [];
applicabilityFn = () => true;
submitScanConfig();
const normalZero = {{
  alerts: [...alerts],
  wsCount: wsSent.length,
  shownTabs: [...shownTabs],
  savedStorageCount,
}};

// 2. submitScanConfig where selected checks are all filtered out by isScannerApplicable
resetCapture();
selectedChecksList = ['privesc', 'race_condition'];
applicabilityFn = () => false;
submitScanConfig();
const normalFilteredZero = {{
  alerts: [...alerts],
  wsCount: wsSent.length,
  shownTabs: [...shownTabs],
  savedStorageCount,
}};

// 3. submitHybridScan with 0 selected checks
resetCapture();
selectedChecksList = [];
applicabilityFn = () => true;
submitHybridScan();
const hybridZero = {{
  alerts: [...alerts],
  wsCount: wsSent.length,
  shownTabs: [...shownTabs],
  savedStorageCount,
}};

// 4. submitHybridScan where selected checks are all filtered out by isScannerApplicable
resetCapture();
selectedChecksList = ['privesc'];
applicabilityFn = () => false;
submitHybridScan();
const hybridFilteredZero = {{
  alerts: [...alerts],
  wsCount: wsSent.length,
  shownTabs: [...shownTabs],
  savedStorageCount,
}};

// 5. submitAgentScan with 0 deterministic checks selected -> allowed
resetCapture();
selectedChecksList = [];
applicabilityFn = () => false;
submitAgentScan();
const agentZero = {{
  alerts: [...alerts],
  wsCount: wsSent.length,
  sentConfig: wsSent[0] ? wsSent[0].config : null,
}};

console.log(JSON.stringify({{
  normalZero,
  normalFilteredZero,
  hybridZero,
  hybridFilteredZero,
  agentZero,
}}));
"""
    res = _run_node(script)
    for key in ("normalZero", "normalFilteredZero", "hybridZero", "hybridFilteredZero"):
        case = res[key]
        assert case["wsCount"] == 0, f"Expected ws.send not called for {key}"
        assert case["savedStorageCount"] == 0, f"Expected config not saved for {key}"
        assert case["alerts"] == ["検査項目を1つ以上選択してください。"], f"Unexpected alert for {key}: {case['alerts']}"
        assert case["shownTabs"] == [{"name": "checks", "hasBtn": True}], f"Expected switch to checks tab for {key}"

    assert res["agentZero"]["alerts"] == []
    assert res["agentZero"]["wsCount"] == 1
    assert res["agentZero"]["sentConfig"]["agent_mode"] is True


@pytest.mark.parametrize(
    ("cfg_overrides", "should_reject"),
    [
        ({"checks": []}, True),
        ({"checks": ["  ", "\t", ""]}, True),
        ({"hybrid_mode": True, "checks": []}, True),
        ({"hybrid_mode": True, "checks": ["   "]}, True),
        ({}, False),
        ({"checks": None}, False),
        ({"agent_mode": True, "checks": []}, True),
        ({"agent_mode": True, "checks": ["  "]}, True),
        ({"agent_mode": True, "checks": ["xss"]}, False),
        # 定期スキャン経路: checks なしで保存＝portal の「既定」→ 拒否せず既定 checks で実行
        ({"_schedule_checks": []}, False),
        ({"_schedule_checks": None}, False),
        ({"_schedule_checks": ["xss"]}, False),
    ],
)
def test_backend_run_one_scan_zero_checks_gate(tmp_path, monkeypatch, cfg_overrides, should_reject):
    """Verify run_one_scan rejects explicit empty/whitespace checks in all three modes before emit_scan_started, while allowing omitted checks."""
    import asyncio
    import sys
    from unittest.mock import MagicMock
    import uvicorn
    import main
    from wscan.monitor import MonitorServer

    scan_engine_calls = []
    agent_engine_calls = []
    emitted_statuses = []
    scan_started_events = []
    done = asyncio.Event()
    server_ref = []

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    scan_data = {
        "url": "http://fixture.test/",
        "llm": "none",
        **cfg_overrides,
    }
    submitted = False

    real_trigger = MonitorServer.trigger_due_schedules
    monkeypatch.setattr(MonitorServer, "_settings_path", lambda self: tmp_path / "settings.json")

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            if "_schedule_checks" in cfg_overrides:
                monitor.add_schedule(scan_data["url"], cfg_overrides["_schedule_checks"], 2, 1)
                assert real_trigger(monitor) is not None
            else:
                monitor.scan_request_data = scan_data
                monitor.scan_request_event.set()
        else:
            if server_ref:
                server_ref[0].should_exit = True
            done.set()

    class FakeScanEngine:
        def __init__(self, **kwargs):
            scan_engine_calls.append(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            return

        def _terminal_status(self):
            return "done"

    class FakeAgentEngine:
        def __init__(self, **kwargs):
            agent_engine_calls.append(kwargs)
            self.output_dir = tmp_path

        async def run(self):
            return MagicMock(error=None, success=True, findings=[], harness_status="done", coverage_gaps=[])

        async def run_recon(self):
            from wscan.agent_engine import AgentHandoffData
            return AgentHandoffData(discovered_urls=["http://fixture.test/"])

    original_emit_status = MonitorServer.emit_status

    async def capture_status(self, message, state="running"):
        emitted_statuses.append((message, state))
        return await original_emit_status(self, message, state)

    original_emit_scan_started = MonitorServer.emit_scan_started

    async def capture_scan_started(self, config):
        scan_started_events.append(config)
        return await original_emit_scan_started(self, config)

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "emit_status", capture_status)
    monkeypatch.setattr(MonitorServer, "emit_scan_started", capture_scan_started)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgentEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "0"])

    args = main.parse_args()
    asyncio.run(asyncio.wait_for(main.run_serve(args), timeout=5))

    if should_reject:
        assert args._scan_terminal_status == "failed"
        assert scan_started_events == []
        assert scan_engine_calls == []
        assert agent_engine_calls == []
        assert ("検査項目が1つも選択されていないためスキャンを開始できません。", "error") in emitted_statuses
    else:
        assert len(scan_started_events) == 1
        if cfg_overrides.get("agent_mode"):
            assert len(agent_engine_calls) == 1
        else:
            assert len(scan_engine_calls) == 1
            from tests.test_default_checks_coverage import EXPECTED_DEFAULT_CHECKS
            expected_checks = cfg_overrides.get("_schedule_checks") or list(EXPECTED_DEFAULT_CHECKS)
            assert scan_engine_calls[0]["checks"] == expected_checks


def test_app_role_models_report_parity():
    """Verify /app renderSettingsSchemaForm renders cfgReportModel and buildScanPayload outputs role_models.report."""
    script = """
const { renderSettingsSchemaForm, buildScanPayload } = require('./templates/ui/setup-module.js');

function makeElement(tag) {
  const children = [];
  const attrs = {};
  return {
    tagName: tag,
    children: children,
    id: '',
    className: '',
    value: '',
    dataset: {},
    style: {},
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k] !== undefined ? attrs[k] : null; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(c) { children.push(c); c.parentNode = this; },
    addEventListener() {},
    classList: { add() {}, remove() {}, contains() { return false; } },
  };
}

const container = makeElement('div');
const fieldMap = {};
renderSettingsSchemaForm(container, [{
  key: 'role_models',
  type: 'object',
  label: 'ロール別モデル',
}], {
  document: { createElement: makeElement },
  currentMode: 'normal',
  fieldMap: fieldMap,
  fieldWrappers: [],
});

const grid = fieldMap['role_models'];
const renderedInputs = [];
(grid.children || []).forEach(row => {
  (row.children || []).forEach(ch => {
    if (ch.tagName === 'input') renderedInputs.push(ch.id);
  });
});

const values = {
  cfgInputUrl: 'https://example.test',
  cfgPlannerModel: 'p-model',
  cfgPayloadModel: 'pay-model',
  cfgAdaptiveModel: 'a-model',
  cfgTriageModel: 't-model',
  cfgReportModel: 'r-model',
};
const normalPayload = buildScanPayload('normal', { values, checks: ['sqli'] });
const hybridPayload = buildScanPayload('hybrid', { values, checks: ['sqli'] });

console.log(JSON.stringify({
  renderedInputs,
  normalRoleModels: normalPayload.role_models,
  hybridRoleModels: hybridPayload.role_models,
}));
"""
    res = _run_node(script)
    assert res["renderedInputs"] == [
        "cfgPlannerModel",
        "cfgPayloadModel",
        "cfgAdaptiveModel",
        "cfgTriageModel",
        "cfgReportModel",
    ]
    expected_roles = {
        "planner": "p-model",
        "payload": "pay-model",
        "adaptive": "a-model",
        "triage": "t-model",
        "report": "r-model",
    }
    assert res["normalRoleModels"] == expected_roles
    assert res["hybridRoleModels"] == expected_roles

