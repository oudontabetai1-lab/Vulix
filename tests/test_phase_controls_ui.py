"""実行設定・確認・操作の画面と読取り投影（node と TestClient のみ、対象通信・browser なし）。"""
import json
import subprocess
from pathlib import Path

import pytest

from tests.test_phase_controls_api import client, live, post, server  # noqa: F401  fixture
from wscan import phase_api, phase_contract as pc, scan_resume
from wscan.capability_manifest import build_capability_manifest
from wscan.settings_schema import build_settings_schema

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "templates/ui/phase-controls-module.js"
EXECUTION_URL = "/api/v1/scans/scan/execution"


@pytest.fixture
def opened(monkeypatch):
    monkeypatch.setattr(phase_api, "start_enabled", lambda: True)


def view_of(server):
    return client(server).get(EXECUTION_URL).json().get("operator")


def send(server, view, kind, cid, **extra):
    return post(server, {"command_id": cid, "kind": kind, "identity": view["identity"],
                         "expected_revision": view["revision"], **extra})


def node(script: str):
    proc = subprocess.run(["node", "-"], input=script, capture_output=True, text=True,
                          check=True, cwd=ROOT)
    return json.loads(proc.stdout)


# ── 能力の宣言 ─────────────────────────────────────────────


def test_closed_gate_declares_nothing(server, live):
    assert phase_api.capability() is None
    assert "execution" not in client(server).get("/api/v1/settings/schema").json()
    body = client(server).get(EXECUTION_URL).json()
    assert body["phase_execution"] and "operator" not in body


def test_opened_gate_declares_only_what_the_driver_does(opened, server):
    declared = client(server).get("/api/v1/settings/schema").json()["execution"]
    assert declared == phase_api.capability()
    assert declared["depths"] == ["quick", "adaptive", "full"]
    assert declared["start_phases"] == ["prepare"] and declared["confirm_phases"] == ["discover"]


# ── 読取り投影 ─────────────────────────────────────────────


def test_buttons_follow_the_reducer(opened, server, live):
    view = view_of(server)
    assert view["live"] and view["status"] == "running" and view["confirmation"] is None
    assert {"pause", "stop_at_safe_boundary", "cancel",
            "finish_current_phase_then_boundary"} <= set(view["commands"])
    assert "resume" not in view["commands"]
    assert send(server, view, "pause", "p1").status_code == 200
    paused = view_of(server)
    assert "resume" in paused["commands"] and "pause" not in paused["commands"]
    # 古い revision の操作は適用しない。
    stale = send(server, view, "cancel", "old")
    assert stale.status_code == 409 and stale.json()["reason_code"] == "stale_revision"
    assert view_of(server)["status"] != "canceled"


def test_confirmation_facts_come_from_the_server(opened, server, live):
    live.advance_phase(pc.Phase.DISCOVER)
    live.open_boundary_confirmation(pc.Phase.EXPLORE)
    view = view_of(server)
    confirmation = view["confirmation"]
    assert confirmation["from_phase"] == "discover" and confirmation["visit_number"] == 1
    assert 0 < confirmation["remaining_seconds"] <= 600 and confirmation["pages"] is None
    assert "cancel" in view["commands"] and "pause" not in view["commands"]
    live.expire_pending_confirmation(force_timeout=True)
    after = view_of(server)
    assert after["confirmation"] is None


def test_unknown_reservation_is_not_reported_as_zero(opened, server, live):
    budget = view_of(server)["budget"]
    state = live.execution_state
    assert {"target_requests", "active_seconds", "work_steps", "concurrency"} <= set(budget)
    for key, row in budget.items():
        assert ("reserved" in row) == (key in state.budget_ref.reserved)
        assert row["used"] == state.budget_ref.used.get(key)


def test_stored_run_offers_no_live_controls(opened, server, live):
    live.close()
    server.bind_phase_owner(None)
    view = view_of(server)
    assert view and not view["live"] and view["commands"] == [] and view["confirmation"] is None


def test_history_resume_needs_a_restartable_boundary(opened, server, live):
    live.close()
    server.bind_phase_owner(None)
    server.api_scan_id = server.current_scan_id = ""
    server.scan_in_progress = False
    info = client(server).get("/api/v1/scans/scan/resume").json()
    view = view_of(server)
    assert info["reason"] != scan_resume.EXECUTION_REQUIRED
    if not view["resumable"]:
        assert not info["resumable"]


# ── 画面の純粋関数 ──────────────────────────────────────────


def test_screen_rules():
    result = node(f"""
const m = require('./templates/ui/phase-controls-module.js');
const capability = {json.dumps({
    "depths": ["quick", "adaptive", "full"], "phases": [p.value for p in pc.PHASE_ORDER],
    "boundary_phases": [p.value for p in pc.SUPPORTED_BOUNDARY_PHASES], "start_phases": ["prepare"],
    "confirm_phases": ["discover"], "finite_checks": ["security_headers"]})};
const limits = {{ target_requests: '3', active_seconds: '30', work_steps: '3', concurrency: '1' }};
const none = {{ target_requests: '', active_seconds: '', work_steps: '', concurrency: '' }};
const form = (depth, extra) => ({{ depth, start_phase: 'prepare', end_phase: 'finalize', boundaries: {{}}, limits, ...extra }});
const payload = {{ url: 'http://127.0.0.1/', checks: ['security_headers'], llm: 'none' }};
const same = m.withExecution(capability, form(''), payload);
const full = m.withExecution(capability, form('full', {{ limits: none, boundaries: {{ discover: 'confirm', explore: 'confirm' }} }}), payload);
const quick = m.withExecution(capability, form('quick', {{ boundaries: {{ discover: 'confirm' }} }}), payload);
const block = (f, p) => m.blockReason(capability, f, p || payload, false);
const identity = {{ scan_id: 's', run_id: 'r' }};
console.log(JSON.stringify({{
  same: same === payload && !('execution' in same),
  full, quick,
  blocked: [
    block(form('quick', {{ limits: none }})), block(form('quick', {{ start_phase: 'explore' }})),
    block(form('full', {{ end_phase: 'prepare', start_phase: 'explore' }})),
    block(form('quick'), {{ ...payload, checks: ['xss'] }}), block(form('quick'), {{ ...payload, llm: 'ollama' }}),
    block(form('full'), {{ ...payload, hybrid_mode: true }}), block(form('full'), {{ ...payload, output_dir: 'x' }}),
    block(form('full', {{ limits: {{ ...none, concurrency: '1' }} }})),
  ],
  allowed: [block(form('')), block(form('quick')), block(form('full', {{ limits: none }}))],
  stale: m.isStale({{ identity, revision: 5 }}, {{ identity, revision: 4 }}),
  fresh: [m.isStale({{ identity, revision: 5 }}, {{ identity, revision: 5 }}),
          m.isStale({{ identity, revision: 5 }}, {{ identity: {{ ...identity, run_id: 'n' }}, revision: 1 }})],
  ids: [m.newId(), m.newId()],
  unknown: m.label('some_new_reason', false),
  words: [m.label('stop_at_safe_boundary', false), m.label('canceled', false), m.label('partial', false)],
}}));
""")
    assert result["same"]
    assert all(result["blocked"]) and not any(result["allowed"])
    actions = {b["after"]: b["action"] for b in result["full"]["execution"]["boundaries"]}
    assert actions["discover"] == "confirm" and actions["explore"] == "auto"
    assert "execution_limits" not in result["full"]
    assert {b["action"] for b in result["quick"]["execution"]["boundaries"]} == {"auto"}
    assert result["quick"]["execution_limits"]["target_requests"] == 3
    assert result["stale"] and not any(result["fresh"])
    assert result["ids"][0] != result["ids"][1] and len(result["ids"][0]) <= 64
    assert result["unknown"] == "some_new_reason"
    assert len(set(result["words"])) == 3


@pytest.mark.parametrize("declared", [False, True])
def test_setup_adds_controls_only_when_declared(declared, monkeypatch):
    monkeypatch.setattr(phase_api, "start_enabled", lambda: declared)
    schema = build_settings_schema()
    if declared:
        schema["execution"] = phase_api.capability()
    result = node(f"""
require('./templates/ui/phase-controls-module.js');
const {{ renderSetupView }} = require('./templates/ui/setup-module.js');
const byId = {{}};
function make(tag) {{
  const attrs = {{}}, listeners = {{}}, children = [];
  return {{
    tagName: tag, children, hidden: false, className: '', value: '', textContent: '', dataset: {{}}, style: {{}},
    get firstChild() {{ return children[0]; }}, get nextSibling() {{ return null; }},
    setAttribute(k, v) {{ attrs[k] = String(v); if (k === 'id') this.id = String(v); }},
    getAttribute(k) {{ return attrs[k] ?? null; }}, removeAttribute(k) {{ delete attrs[k]; }},
    appendChild(c) {{ children.push(c); return c; }}, append(...c) {{ children.push(...c); }},
    insertBefore(c) {{ children.push(c); return c; }}, replaceChildren(...c) {{ children.splice(0, children.length, ...c); }},
    addEventListener(type, fn) {{ (listeners[type] ||= []).push(fn); }},
    dispatch(type) {{ (listeners[type] || []).forEach((fn) => fn({{ preventDefault() {{}} }})); }},
    focus() {{}}, classList: {{ add() {{}}, remove() {{}}, toggle() {{}}, contains() {{ return false; }} }},
    querySelector() {{ return null; }}, querySelectorAll() {{ return []; }},
  }};
}}
const doc = {{ documentElement: {{ lang: 'ja' }}, createElement: make,
  getElementById: (id) => byId[id] || null, querySelectorAll: () => [] }};
const container = make('div');
let started = null;
renderSetupView(container, {json.dumps(schema)}, {{ document: doc,
  capabilityManifest: {json.dumps(build_capability_manifest())}, onStartScan: (p) => {{ started = p; }} }});
(function index(n) {{ if (n.id) byId[n.id] = n; (n.children || []).forEach((c) => typeof c === 'object' && index(c)); }})(container);
byId.cfgInputUrl.value = 'http://127.0.0.1/';
byId.setupStartScanBtn.dispatch('click');
const out = {{ section: Boolean(byId.setupExecution), started }};
if (byId.cfgExecDepth) {{
  byId.cfgExecDepth.value = 'quick';
  byId.cfgExecDepth.dispatch('change');
  byId.setupExecution.dispatch('change');
  container.children.forEach((c) => c.dispatch && c.dispatch('change'));
  started = null;
  byId.setupStartScanBtn.dispatch('click');
  out.quickStarted = started;
}}
console.log(JSON.stringify(out));
process.exit(0);
""")
    assert result["section"] is declared
    assert result["started"] and not {"execution", "execution_limits", "command_id",
                                      "start_intent"} & set(result["started"])
    if declared:
        assert result["quickStarted"] is None  # 承認と上限が無ければ通常の開始に落ちない


def test_screen_code_keeps_ids_out_of_storage_and_markup():
    source = MODULE.read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "localStorage", "sessionStorage", "location.hash", "console."):
        assert forbidden not in source
    for page in ("templates/app.html", "templates/dashboard.html"):
        assert "/ui/phase-controls-module.js" in (ROOT / page).read_text(encoding="utf-8")
