"""Decision E 契約テスト: Setup 一般書き出し省略・欠落維持・未知プロファイル拒否・再開凍結・API 検証。"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

from fastapi.testclient import TestClient

from wscan.checkpoint import CheckpointState, save_checkpoint
import wscan.monitor as monitor_mod
from wscan.monitor import MonitorServer
from wscan.scan_resume import resume_info
from wscan.settings_schema import build_settings_schema
from wscan.test_values_runtime import ValueRuntime

ROOT = Path(__file__).resolve().parents[1]


def _run_node(script: str) -> dict:
    proc = subprocess.run(
        ["node", "-"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(proc.stdout)


def test_setup_general_export_omits_test_values_and_import_preserves_or_rejects():
    schema = build_settings_schema()
    script = f"""
const setup = require('./templates/ui/setup-module.js');
require('./templates/ui/config-transfer.js');

const elements = new Map();
function makeEl(tag) {{
  const attrs = {{}};
  const listeners = {{}};
  const el = {{
    tagName: tag.toUpperCase(),
    id: '',
    type: '',
    className: '',
    value: '',
    checked: false,
    disabled: false,
    hidden: false,
    textContent: '',
    dataset: {{}},
    children: [],
    options: [],
    style: {{}},
    setAttribute(k, v) {{ attrs[k] = String(v); }},
    getAttribute(k) {{ return attrs[k] ?? null; }},
    removeAttribute(k) {{ delete attrs[k]; }},
    addEventListener(type, fn) {{ (listeners[type] ||= []).push(fn); }},
    dispatchEvent(ev) {{ (listeners[ev.type] || []).forEach(fn => fn(ev)); }},
    appendChild(child) {{
      this.children.push(child);
      if (this.tagName === 'SELECT' && child.tagName === 'OPTION') this.options.push(child);
      if (child.id) elements.set(child.id, child);
      return child;
    }},
    append(...nodes) {{ nodes.forEach(n => this.appendChild(n)); }},
    replaceChildren(...nodes) {{ this.children = []; this.options = []; nodes.forEach(n => this.appendChild(n)); }},
    remove() {{}},
    click() {{}},
    focus() {{}},
    querySelector() {{ return null; }},
    querySelectorAll() {{ return []; }},
  }};
  return el;
}}

const doc = {{
  body: makeEl('body'),
  createElement: makeEl,
  getElementById(id) {{ return elements.get(id) || null; }},
  querySelectorAll(sel) {{
    if (sel.includes('data-check')) return [];
    return [];
  }},
  defaultView: {{
    Event: class Event {{ constructor(type) {{ this.type = type; }} }},
    Blob: class Blob {{ constructor(parts) {{ this.text = parts.join(''); }} }},
    URL: {{
      lastBlob: null,
      createObjectURL(blob) {{ this.lastBlob = blob; return 'blob:fake'; }},
      revokeObjectURL() {{}},
    }},
    setTimeout(fn) {{ fn(); }},
  }},
}};

// Register minimal Setup controls including test_value_profile and test_value.
const urlIn = makeEl('input'); urlIn.id = 'cfgInputUrl'; urlIn.value = 'https://target.example.test';
elements.set(urlIn.id, urlIn);
const depthIn = makeEl('input'); depthIn.id = 'cfgDepth'; depthIn.value = '2';
elements.set(depthIn.id, depthIn);

const tvProf = makeEl('select'); tvProf.id = 'cfgTestValueProfile';
const optInherit = makeEl('option'); optInherit.value = ''; optInherit.textContent = 'inherit';
const optKnown = makeEl('option'); optKnown.value = 'staging'; optKnown.textContent = 'Staging (staging)';
tvProf.append(optInherit, optKnown);
tvProf.value = 'staging';
tvProf.dataset.knownProfiles = JSON.stringify(['staging']);
elements.set(tvProf.id, tvProf);

const tvOv = makeEl('textarea'); tvOv.id = 'cfgTestValueOverrides';
tvOv.value = 'q=override_val\\ncity=Osaka';
elements.set(tvOv.id, tvOv);

const tvResumeNote = makeEl('p'); tvResumeNote.id = 'cfgTestValueResumeNote'; tvResumeNote.hidden = true;
elements.set(tvResumeNote.id, tvResumeNote);

const postedCalls = [];
const api = {{
  createScope() {{ return this; }},
  cancelAll() {{}},
  async get(path) {{
    if (path.includes('/resume')) {{
      return {{
        ok: true,
        data: {{
          resumable: true,
          target: 'https://target.example.test',
          checks: ['xss'],
          completed_units: 3,
          mode: 'normal',
          config: {{ url: 'https://target.example.test', depth: 2 }},
          needs_input: [],
          test_values_snapshot: {{
            frozen: true,
            legacy: false,
            active_profile: 'staging',
            active_profile_name: 'Staging',
            rule_count: 2,
            default_count: 1,
            override_count: 1,
          }},
        }},
      }};
    }}
    return {{ ok: false }};
  }},
  async post(path, body) {{
    postedCalls.push({{ path, body }});
    if (path === '/api/v1/scan/check') return {{ ok: true, data: {{ warnings: [], scope_error: '' }} }};
    if (path === '/api/auto-config') return {{ ok: true, data: {{ depth: 3 }} }};
    return {{ ok: false }};
  }},
}};

const confirmLog = [];
global.VulixConfirmDialog = {{
  closeActive() {{}},
  async confirm(opts) {{
    confirmLog.push(opts);
    return {{ checked: true }};
  }},
}};
global.VulixSummaryReader = {{
  isSecretKey(name) {{ return /pass|secret|token|key/i.test(String(name)); }},
  redactDisplayUrl(u) {{ return u; }},
  redactErrorText(t) {{ return t; }},
}};

const root = makeEl('div');
const transfer = global.VulixConfigTransfer.create({{
  document: doc,
  root,
  setup,
  schema: {json.dumps(schema)},
  api,
  getMode: () => 'normal',
  applyMode: () => {{}},
}});

(async () => {{
  // 1. General Setup export omits test_values, test_value_profile, test_value with explicit summary.
  elements.get('setupExportButton').dispatchEvent({{ type: 'click' }});
  const exported = JSON.parse(doc.defaultView.URL.lastBlob.text);
  const exportStatus = elements.get('setupTransferStatus').children.map(c => c.textContent).join(' | ');

  // 2. Plan/import with absent test value keys preserves current selection.
  const absentPlan = transfer.plan({{ depth: 3 }});

  // 3. Explicit unknown profile ID is REJECTED rather than silently inherited.
  const unknownPlan = transfer.plan({{ test_value_profile: 'does-not-exist' }});

  // 4. Explicit known profile ID is accepted.
  tvProf.value = '';
  const knownPlan = transfer.plan({{ test_value_profile: 'staging' }});

  // 5. Full test_values object in Setup import is rejected with Manager guidance.
  const fullCfgPlan = transfer.plan({{ test_values: {{ defaults: {{ fallback: 'x' }} }} }});

  // 6. Typed test_value array accepts valid NAME=VALUE and rejects secret-like names & non-arrays.
  const validOvPlan = transfer.plan({{ test_value: ['q=alpha'] }});
  const badOvTypePlan = transfer.plan({{ test_value: 'q=alpha' }});
  const secretOvPlan = transfer.plan({{ test_value: ['password=1234'] }});

  // 7. autoConfig never feeds test_value / test_value_profile / test_values to LLM.
  elements.get('setupAutoDescription').value = 'Test site quickly';
  elements.get('setupAutoButton').dispatchEvent({{ type: 'click' }});
  await new Promise(r => setTimeout(r, 10));
  const autoReq = postedCalls.find(c => c.path === '/api/auto-config')?.body || null;

  // 8. Resume freezes controls, strips test value keys from payload, and unlocks on release.
  tvProf.value = 'staging';
  tvOv.value = 'q=custom';
  transfer.startResume('scan_001');
  await new Promise(r => setTimeout(r, 20));
  const frozenWhileResume = {{
    profDisabled: tvProf.disabled,
    ovDisabled: tvOv.disabled,
    resumeNoteVisible: !tvResumeNote.hidden,
    resumeNoteText: tvResumeNote.textContent,
    decorated: transfer.decorate({{ url: 'https://target.example.test', test_value_profile: 'staging', test_value: ['q=1'] }}),
  }};
  elements.get('setupResumeRelease').dispatchEvent({{ type: 'click' }});
  const afterRelease = {{
    profDisabled: tvProf.disabled,
    ovDisabled: tvOv.disabled,
    resumeNoteHidden: tvResumeNote.hidden,
  }};

  console.log(JSON.stringify({{
    exportedHasTv: ('test_values' in exported) || ('test_value_profile' in exported) || ('test_value' in exported),
    exportStatus,
    absentChanges: absentPlan.changes.map(c => c.key),
    unknownRejected: unknownPlan.rejected,
    knownChanges: knownPlan.changes,
    fullCfgRejected: fullCfgPlan.rejected,
    validOvChanges: validOvPlan.changes,
    badOvTypeRejected: badOvTypePlan.rejected,
    secretOvRejected: secretOvPlan.rejected,
    autoReq,
    frozenWhileResume,
    afterRelease,
  }}));
}})();
"""
    res = _run_node(script)
    assert res["exportedHasTv"] is False
    assert "test_value_profile" in res["exportStatus"]
    assert res["absentChanges"] == ["depth"]
    assert any("未知のプロファイル" in r["reason"] for r in res["unknownRejected"])
    assert any(c["key"] == "test_value_profile" and c["to"] == "staging" for c in res["knownChanges"])
    assert any("専用読み込み" in r["reason"] for r in res["fullCfgRejected"])
    assert any(c["key"] == "test_value" and c["to"] == "q=alpha" for c in res["validOvChanges"])
    assert res["badOvTypeRejected"]
    assert res["secretOvRejected"]
    assert res["autoReq"] is not None
    assert "test_value" not in json.dumps(res["autoReq"])
    assert res["frozenWhileResume"]["profDisabled"] is True
    assert res["frozenWhileResume"]["ovDisabled"] is True
    assert res["frozenWhileResume"]["resumeNoteVisible"] is True
    assert "staging" in res["frozenWhileResume"]["resumeNoteText"]
    assert "test_value_profile" not in res["frozenWhileResume"]["decorated"]
    assert "test_value" not in res["frozenWhileResume"]["decorated"]
    assert res["afterRelease"] == {"profDisabled": False, "ovDisabled": False, "resumeNoteHidden": True}


def test_serve_api_rejects_unknown_explicit_profile_and_resume_info_summarizes_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    srv._update_settings(lambda s: s.update(test_values={
        "revision": 1,
        "active_profile": "p1",
        "profiles": [{"id": "p1", "name": "Prod Like", "defaults": {"fallback": "ok"}, "rules": []}],
        "defaults": {},
        "rules": [],
    }))

    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        # Unknown explicit profile ID rejects with 400 rather than silently inheriting active_profile.
        bad = client.post("/api/v1/scan", json={
            "config": {"url": "http://127.0.0.1:9999/", "test_value_profile": "unknown-prof"}
        })
        assert bad.status_code == 400
        assert bad.json()["reason_code"] == "invalid_test_values"

        # Valid explicit profile ID is accepted.
        good = client.post("/api/v1/scan", json={
            "config": {"url": "http://127.0.0.1:9999/", "test_value_profile": "p1"}
        })
        assert good.status_code in (200, 202)

    # Resume info summarizes frozen snapshot without leaking raw override values.
    scan_dir = tmp_path / "20261228_010000"
    scan_dir.mkdir()
    rt = ValueRuntime(
        {"active_profile": "p1", "profiles": [{"id": "p1", "name": "Prod Like", "defaults": {}, "rules": []}]},
        overrides=["q=PRIVATE_OVERRIDE_VALUE"],
    )
    cp = CheckpointState(target_url="http://127.0.0.1:9999/", checks=["xss"], test_values=rt.snapshot())
    save_checkpoint(scan_dir, cp)
    info = resume_info(scan_dir, running=False)
    assert info["resumable"] is True
    assert info["test_values_snapshot"]["frozen"] is True
    assert info["test_values_snapshot"]["legacy"] is False
    assert info["test_values_snapshot"]["active_profile"] == "p1"
    assert info["test_values_snapshot"]["active_profile_name"] == "Prod Like"
    assert info["test_values_snapshot"]["override_count"] == 1
    assert "PRIVATE_OVERRIDE_VALUE" not in json.dumps(info)
