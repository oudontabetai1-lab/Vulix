"""実行設定・確認・操作の画面と読取り投影（node と TestClient のみ、対象通信・browser なし）。"""
import json
import subprocess
from pathlib import Path

import pytest

from tests.test_phase_controls_api import client, live, post, server  # noqa: F401  fixture
from wscan import phase_api, phase_contract as pc, phase_runtime as runtime, scan_resume
from wscan.capability_manifest import build_capability_manifest
from wscan.phase_settings import Execution, normalize_execution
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
    assert declared["start_phases"] == ["prepare"]
    assert declared["confirm_phases"] == [p.value for p in pc.SUPPORTED_BOUNDARY_PHASES]
    assert declared["confirm_phases_by_depth"]["quick"] == ["prepare", "discover"]


# ── 受け付けた指定は必ず守られる ─────────────────────────


def settings(depth="full", end="finalize", stop=(), confirm=(), **extra):
    actions = {**dict.fromkeys(stop, "stop"), **dict.fromkeys(confirm, "confirm")}
    execution = {"schema_version": 1, "depth": depth, "start_phase": "prepare", "end_phase": end,
                 "boundaries": [{"after": p.value, "action": actions.get(p.value, "auto")}
                                for p in pc.SUPPORTED_BOUNDARY_PHASES]}
    if "plan_review_required" in extra:
        execution["plan_review_required"] = extra.pop("plan_review_required")
    limits = {"target_requests": 3, "active_seconds": 30, "work_steps": 3, "concurrency": 1}
    return {"url": "http://127.0.0.1:9/", "checks": ["security_headers"], "llm": "none",
            "execution": execution, **({} if depth == "full" else {"execution_limits": limits}), **extra}


ACCEPTED = [
    *[settings(confirm=[p.value]) for p in pc.SUPPORTED_BOUNDARY_PHASES],
    settings("quick", confirm=["discover"]),
    settings("adaptive", confirm=["prepare"], target_urls=["http://127.0.0.1:9/a"]),
    settings(confirm=["discover"], end="discover"),
    settings(interactive_plan=True, use_planner=False),
    settings(interactive_plan=True, use_planner=0),
    settings(interactive_plan=True, use_planner=""),
    settings(confirm=["discover"]), settings(confirm=["discover"], end="explore"),
    settings(confirm=["discover"], login_url="http://127.0.0.1:9/login"),
    settings(stop=["prepare"]), settings(stop=["discover"]), settings(stop=["explore"]),
    settings(stop=["validate"]), settings("quick", stop=["prepare"]), settings("quick", stop=["discover"]),
    settings("quick", stop=["explore", "validate"]),
    settings(interactive_crawl_review=True), settings(interactive_plan=True),
    settings(plan_review_required=True), settings(plan_review_required=True, use_planner=False),
    settings(interactive_crawl_review=False, interactive_plan=False),
]
REFUSED = [
    (settings("quick", confirm=["explore"]), "boundaries.explore"),
    (settings("adaptive", confirm=["validate"], target_urls=["http://127.0.0.1:9/a"]), "boundaries.validate"),
    (settings(confirm=["discover"], end="prepare"), "boundaries.discover"),
    (settings("quick", interactive_crawl_review=True), "interactive_crawl_review"),
    (settings(stop=["discover"], interactive_crawl_review=True), "interactive_crawl_review"),
    (settings(end="discover", interactive_crawl_review=True), "interactive_crawl_review"),
    (settings("quick", interactive_plan=True), "interactive_plan"),
    (settings(end="discover", interactive_plan=True), "interactive_plan"),
    (settings(interactive_plan=True, login_url="http://127.0.0.1:9/login"), "interactive_plan"),
    (settings(plan_review_required=True, login_url="http://127.0.0.1:9/login"), "plan_review_required"),
    (settings(plan_review_required=True, end="prepare"), "plan_review_required"),
]


@pytest.mark.parametrize("config", ACCEPTED)
def test_accepted_confirm_and_stop_settings(config):
    assert isinstance(normalize_execution(config), Execution)


@pytest.mark.parametrize("config,field", REFUSED)
def test_unwaitable_confirmations_are_refused_the_same_way(opened, server, config, field):
    checked = client(server).post("/api/v1/scan/check", json={"config": config}).json()
    assert checked["execution_error"] == "confirm_boundary_unsupported" and checked["execution_field"] == field
    body = {"config": config, "command_id": "start-1", "start_intent": {
        "command_id": "start-1", "kind": "start", "config": config, "execution": config["execution"]}}
    started = client(server).post("/api/v1/scan", json=body)
    assert started.status_code == 422, started.text
    assert started.json() == {"reason_code": "confirm_boundary_unsupported", "reasons": [field]}
    assert not server.scan_request_event.is_set()


@pytest.mark.parametrize("after", [p.value for p in pc.SUPPORTED_BOUNDARY_PHASES])
def test_every_accepted_stop_closes_sending_at_that_boundary(tmp_path, after):
    execution = normalize_execution(settings(stop=[after]))
    intent = pc.validate_start_intent({"command_id": "s", "kind": "start", "config": {},
                                       "execution": settings(stop=[after])["execution"]},
                                      capabilities=execution.capabilities)
    owner, _ = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", intent=intent,
        target_url="http://127.0.0.1:9/", checks=["security_headers"])
    try:
        entered = []
        for phase in (pc.Phase.DISCOVER, pc.Phase.EXPLORE, pc.Phase.VALIDATE):  # driver が渡す順
            owner.advance_phase(phase)
            entered.append(owner.execution_state.phase)
        order = [p.value for p in pc.PHASE_ORDER]
        assert all(order.index(p.value) <= order.index(after) or p == pc.Phase.FINALIZE for p in entered)
        if after != "validate":  # 仕上げは送信しないので、検証の後の停止は通常の終了と同じ
            assert owner.fence_active() and owner.execution_state.reason_code == "planned_boundary_stop"
    finally:
        owner.close()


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
    stale = send(server, view, "resume", "old")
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


def test_recording_only_run_gets_no_operator_view(opened, server, tmp_path):
    execution = settings()["execution"]
    intent = pc.validate_start_intent({"command_id": "r", "kind": "start", "config": {}, "execution": execution})
    owner, _ = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", intent=intent,
        target_url="http://127.0.0.1:9/", checks=["security_headers"], recording_only=True)
    try:
        server.api_scan_id = server.current_scan_id = "scan"
        server.bind_phase_owner(owner)
        body = client(server).get(EXECUTION_URL).json()
        assert body["phase_execution"] and "operator" not in body
    finally:
        owner.close()
    server.bind_phase_owner(None)
    assert "operator" not in client(server).get(EXECUTION_URL).json()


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


def test_history_list_does_not_read_authority_records(opened, server, live, monkeypatch):
    def unexpected(_directory):
        raise AssertionError("一覧で checkpoint を読んだ")

    live.close()
    server.bind_phase_owner(None)
    server.api_scan_id = server.current_scan_id = ""
    server.scan_in_progress = False
    monkeypatch.setattr(phase_api, "stored_state", unexpected)
    assert [(row["id"], row["resume_blocked"]) for row in server._list_scans()] == [("scan", "")]


# ── 画面の純粋関数 ──────────────────────────────────────────


def test_screen_rules():
    result = node(f"""
const m = require('./templates/ui/phase-controls-module.js');
const capability = {json.dumps({
    "depths": ["quick", "adaptive", "full"], "phases": [p.value for p in pc.PHASE_ORDER],
    "boundary_phases": [p.value for p in pc.SUPPORTED_BOUNDARY_PHASES], "start_phases": ["prepare"],
    "confirm_phases": [p.value for p in pc.SUPPORTED_BOUNDARY_PHASES], "finite_checks": ["security_headers"]})};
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
    block(form('quick', {{ boundaries: {{ explore: 'confirm' }} }})),
    block(form('quick'), {{ ...payload, interactive_crawl_review: true }}),
    block(form('full', {{ limits: none, boundaries: {{ discover: 'stop' }} }}), {{ ...payload, interactive_crawl_review: true }}),
    block(form('full', {{ limits: none }}), {{ ...payload, interactive_plan: true, login_url: 'http://127.0.0.1/login' }}),
  ],
  allowed: [block(form('')), block(form('quick')), block(form('full', {{ limits: none }})),
    block(form('full', {{ limits: none, end_phase: 'discover', boundaries: {{ discover: 'confirm' }} }}))],
  stale: m.isStale({{ identity, revision: 5 }}, {{ identity, revision: 4 }}),
  fresh: [m.isStale({{ identity, revision: 5 }}, {{ identity, revision: 5 }}),
          m.isStale({{ identity, revision: 5 }}, {{ identity: {{ ...identity, run_id: 'n' }}, revision: 1 }})],
  ids: [m.newId(), m.newId()],
  unknown: m.label('some_new_reason', false),
  gone: m.statusText({{ live: false, status: 'running', depth: 'quick' }}, false),
  ended: m.statusText({{ live: false, status: 'partial', depth: 'quick' }}, false),
  words: [m.label('stop_at_safe_boundary', false), m.label('canceled', false), m.label('partial', false)],
}}));
""")
    assert result["same"]
    assert all(result["blocked"]) and not any(result["allowed"])
    actions = {b["after"]: b["action"] for b in result["full"]["execution"]["boundaries"]}
    assert actions["discover"] == "confirm" and actions["explore"] == "confirm"
    assert "execution_limits" not in result["full"]
    assert next(b["action"] for b in result["quick"]["execution"]["boundaries"] if b["after"] == "discover") == "confirm"
    assert result["quick"]["execution_limits"]["target_requests"] == 3
    assert result["stale"] and not any(result["fresh"])
    assert result["ids"][0] != result["ids"][1] and len(result["ids"][0]) <= 64
    assert result["unknown"] == "some_new_reason"
    assert "実行していません" in result["gone"] and "実行していません" not in result["ended"]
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



# ── 送信の安全: 見ていない状態へ送らない（偽の DOM と fetch、通信なし） ──

_FAKE_PAGE = r"""
const m = require('./templates/ui/phase-controls-module.js');
function make(tag) {
  const listeners = {}, children = [], attrs = {};
  return { tagName: tag, children, attrs, textContent: '', hidden: false, value: '', checked: false, disabled: false,
    get firstChild() { return children[0]; }, get lastChild() { return children[children.length - 1]; },
    setAttribute(k, v) { attrs[k] = String(v); if (k === 'id') this.id = String(v); },
    removeAttribute(k) { delete attrs[k]; },
    append(...c) { children.push(...c); }, replaceChildren(...c) { children.splice(0, children.length, ...c); },
    addEventListener(t, f) { (listeners[t] ||= []).push(f); },
    click() { (listeners.click || []).forEach((f) => f({})); },
    classList: { toggle() {} } };
}
const doc = { documentElement: { lang: 'ja' }, createElement: make, getElementById: () => null };
const find = (n, id) => (n.id === id ? n : (n.children || []).map((c) => typeof c === 'object' && find(c, id)).find(Boolean));
const tick = () => new Promise((r) => setTimeout(r, 20));
const reply = (status, data) => ({ status, json: async () => data });
"""


def test_press_sends_only_what_was_on_screen():
    result = node(_FAKE_PAGE + r"""
const identity = { scan_id: 's', run_id: 'r', lineage_id: 'l', owner_epoch: 1 };
const base = { identity, live: true, depth: 'quick', boundaries: {}, visits: {}, budget: {}, plan_revision: 0,
  confirmation: null, phase: 'discover', phase_visit_id: 'v1', revision: 5 };
const running = { ...base, status: 'running', commands: ['pause', 'finish_current_phase_then_boundary'] };
const paused = { ...base, status: 'paused', commands: ['resume', 'continue_with_depth:full'] };
const confirmation = { confirmation_id: 'c1', phase_visit_id: 'v1', from_phase: 'discover', to_phase: 'explore',
  visit_number: 1, pages: 2, remaining_seconds: 60 };
const waiting = { ...base, status: 'waiting_for_human', confirmation, commands: ['confirm_boundary', 'refuse_boundary'] };

// latest は押した後の取り直しが返す状態（呼ぶたびに次へ）。サーバーは常に stale_revision で断る。
async function press(shown, command, latest, scanId = 's') {
  const posted = [];
  let reads = 0;
  global.fetch = async (url, init) => {
    if (init?.method !== 'POST') return reply(200, { operator: latest[Math.min(reads++, latest.length - 1)] });
    posted.push(JSON.parse(init.body));
    return reply(409, { reason_code: 'stale_revision' });
  };
  const panel = m.createMonitorPanel(doc, () => scanId);
  panel.show(shown);
  find(panel.element, `phaseCmd-${command.replace(':', '-')}`).click();
  await tick();
  return posted.map((b) => [b.expected_revision, b.phase_visit_id || null]);
}

(async () => {
  const moved = { ...running, revision: 9, phase: 'explore', phase_visit_id: 'v2' };
  const repaused = { ...paused, revision: 9, phase_visit_id: 'v2' };
  console.log(JSON.stringify({
    finishMoved: await press(running, 'finish_current_phase_then_boundary', [moved]),
    finishMovedOnRetry: await press(running, 'finish_current_phase_then_boundary', [running, moved]),
    pause: await press(running, 'pause', [moved]),
    resume: await press(paused, 'resume', [repaused]),
    deeper: await press(paused, 'continue_with_depth:full', [repaused]),
    approve: await press(waiting, 'confirm_boundary', [{ ...waiting, revision: 9 }]),
    refuse: await press(waiting, 'refuse_boundary', [waiting]),
    otherConfirmation: await press(waiting, 'confirm_boundary', [{ ...waiting, confirmation: { ...confirmation, confirmation_id: 'c2' } }]),
    switched: await press(running, 'pause', [null], 'other'),
  }));
  process.exit(0);
})();
""")
    assert result["finishMoved"] == []
    assert result["finishMovedOnRetry"] == [[5, "v1"]]
    assert result["pause"] == [[5, None]]  # 送信を減らす操作は古い表示のまま 1 回で送る
    assert result["resume"] == [[5, None]]
    assert result["deeper"] == [[5, "v1"]]
    assert result["approve"] == [[9, "v1"]] and result["refuse"] == [[5, "v1"]]
    assert result["otherConfirmation"] == []
    assert result["switched"] == []


_START_PAGE = _FAKE_PAGE + r"""
const capability = { depths: ['quick', 'full'], phases: ['prepare', 'discover', 'explore', 'validate', 'finalize'],
  boundary_phases: [], start_phases: ['prepare'], confirm_phases: [], finite_checks: ['security_headers'] };
function section(depth, payload) {
  const sec = m.createStartSection({ document: doc, capability, getPayload: () => payload, onChange() {}, onAccepted() {} });
  find(sec.element, 'cfgExecDepth').value = depth;
  for (const key of ['target_requests', 'active_seconds', 'work_steps', 'concurrency']) {
    find(sec.element, `cfgExecMax-${key}`).value = depth === 'full' ? '' : '3';
  }
  return sec;
}
global.VulixConfirmRisk = { checkScan: (config, ok) => { ok(config); return true; } };
"""


def test_resend_after_lost_response_is_byte_identical():
    result = node(_START_PAGE + r"""
(async () => {
  const bodies = [];
  let revision = 5;
  global.fetch = async (url, init) => {
    if (url.endsWith('/execution')) {
      return reply(200, { operator: { resumable: true, budget: {}, source: { scan_id: 'old', run_id: 'r', revision, phase_visit_id: 'v' } } });
    }
    bodies.push(init.body);
    revision += 2; // サーバーは受け付けて状態を進めたが、応答は失われた
    throw new Error('lost');
  };
  const sec = section('full', { url: 'http://127.0.0.1/', resume_scan_id: 'old', llm: 'none' });
  await sec.submit(); await tick();
  await sec.submit(); await tick();
  console.log(JSON.stringify(bodies));
  process.exit(0);
})();
""")
    assert len(result) == 2 and result[0] == result[1]
    assert json.loads(result[0])["start_intent"]["source"]["revision"] == 5


def test_changing_settings_drops_the_read_approval():
    result = node(_START_PAGE + r"""
(async () => {
  global.fetch = async () => reply(200, { read_targets: ['http://127.0.0.1/'], read_approval: 'token' });
  const sec = section('quick', { url: 'http://127.0.0.1/', checks: ['security_headers'], llm: 'none' });
  const limit = find(sec.element, 'cfgExecMax-work_steps');
  const agree = find(sec.element, 'cfgExecApprove');
  find(sec.element, 'cfgExecPreview').click(); await tick();
  agree.checked = true; sec.refresh();
  const approved = sec.blocked();
  limit.value = '4'; sec.refresh();
  limit.value = '3'; sec.refresh(); // 戻しても、前の承認は使えない
  console.log(JSON.stringify([approved, sec.blocked(), agree.checked]));
  process.exit(0);
})();
""")
    assert result == [False, True, False]


def test_confirmation_is_announced_without_the_countdown():
    result = node(_FAKE_PAGE + r"""
const panel = m.createMonitorPanel(doc, () => 's');
const announce = find(panel.element, 'phaseConfirmAnnounce');
const view = (confirmation) => ({ identity: { scan_id: 's', run_id: 'r' }, live: true, depth: 'full', status: 'waiting_for_human',
  boundaries: {}, visits: {}, budget: {}, commands: [], confirmation });
const confirmation = { from_phase: 'discover', to_phase: 'explore', visit_number: 1, pages: 2, remaining_seconds: 60 };
const read = () => announce.textContent;
panel.show(view(confirmation));
const first = read();
panel.show(view({ ...confirmation, remaining_seconds: 59 }));
const second = read();
panel.show(view(null));
// 残り秒数の要素は、どの live region の中にもない。
const live = (node, inside) => {
  const now = inside || Boolean(node.attrs?.['aria-live']);
  if (node.id === 'phaseRemaining') return now;
  return (node.children || []).some((child) => typeof child === 'object' && live(child, now));
};
console.log(JSON.stringify({ politeness: announce.attrs['aria-live'], first, second, cleared: read(), counted: live(panel.element, false) }));
""")
    assert result["politeness"] == "polite" and "確認が必要です" in result["first"]
    assert result["first"] == result["second"] and "60" not in result["first"]
    assert result["cleared"] == "" and not result["counted"]


def test_screen_code_keeps_ids_out_of_storage_and_markup():
    source = MODULE.read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "localStorage", "sessionStorage", "location.hash", "console."):
        assert forbidden not in source
    for page in ("templates/app.html", "templates/dashboard.html"):
        assert "/ui/phase-controls-module.js" in (ROOT / page).read_text(encoding="utf-8")


# ── フェーズからのやり直し ───────────────────────────────


def test_rerun_is_offered_only_for_finished_or_stored_runs():
    result = node(_FAKE_PAGE + r"""
const panel = m.createMonitorPanel(doc, () => 's');
const view = (extra) => ({ identity: { scan_id: 's', run_id: 'r' }, live: true, depth: 'full', status: 'running',
  boundaries: {}, visits: {}, budget: {}, commands: [], confirmation: null, rerun_phases: ['prepare', 'discover'], ...extra });
const box = find(panel.element, 'phaseRerun');
const shown = [view({}), view({ status: 'partial' }), view({ live: false }), view({ status: 'partial', rerun_phases: [] })]
  .map((v) => { panel.show(v); return !box.hidden; });
panel.show(view({ status: 'completed' }));
console.log(JSON.stringify([shown, find(panel.element, 'phaseRerun-discover').attrs.href]));
""")
    assert result == [[False, True, True, False], "/app#/setup?resume=s&rerun=discover"]


def test_rerun_fixes_the_range_shows_the_rest_and_sends_nothing_until_start():
    result = node(_START_PAGE + r"""
const budget = (used) => ({ target_requests: { limit: 20, used }, active_seconds: { limit: 90, used: 1 },
  work_steps: { limit: 40, used: 2 }, concurrency: { limit: 1, used: 0 } });
async function open(used, language = 'ja') {
  doc.documentElement.lang = language;
  const posted = [];
  global.fetch = async (url, init) => {
    if (init?.method === 'POST') {
      posted.push(JSON.parse(init.body));
      return reply(200, url.endsWith('/check') ? { read_targets: ['u'], read_approval: 't' } : { scan_id: 'n' });
    }
    return reply(200, { operator: { depth: 'quick', resumable: false, rerun_phases: ['prepare', 'discover'],
      budget: budget(used), source: { scan_id: 'old', run_id: 'r', revision: 7, phase_visit_id: 'v' } } });
  };
  const payload = { url: 'http://127.0.0.1/', checks: ['security_headers'], llm: 'none', resume_scan_id: 'old' };
  const sec = m.createStartSection({ document: doc, capability, getPayload: () => payload, onChange() {},
    onAccepted() {}, getRerun: () => 'discover' });
  const at = (id) => find(sec.element, id);
  sec.refresh(); await tick();
  const state = { posted: posted.length, active: sec.active(), blocked: sec.blocked(),
    fixed: ['cfgExecDepth', 'cfgExecStart', 'cfgExecEnd'].map((id) => [at(id).value, at(id).disabled]),
    limitsLocked: at('cfgExecMax-target_requests').disabled,
    summary: at('cfgExecSummary').children.map((n) => n.textContent).join('\n'), status: at('cfgExecStatus').textContent };
  at('cfgExecPreview').click(); await tick();
  at('cfgExecApprove').checked = true; sec.refresh();
  await sec.submit(); await tick();
  state.sent = posted.slice(1).map((b) => [b.start_intent.kind, b.start_intent.rerun_phase, b.start_intent.source.revision]);
  return state;
}
(async () => { console.log(JSON.stringify([await open(5), await open(20), await open(5, 'en')])); process.exit(0); })();
""")
    ready, exhausted, english = result
    assert ready["posted"] == 0 and ready["active"] and ready["blocked"]  # 承認するまで始められない
    assert ready["fixed"] == [["quick", True], ["discover", True], ["discover", True]]
    assert ready["limitsLocked"]
    assert "要求数 15" in ready["summary"] and "承認" in ready["summary"]
    assert "元の検査からは再開できなくなります（記録と結果は残ります）" in ready["summary"]
    assert "the original scan can no longer be resumed (its records and results are kept)" in english["summary"]
    assert ready["sent"] == [["phase_rerun", "discover", 7]]
    assert exhausted["blocked"] and "使い切" in exhausted["status"] and exhausted["sent"] == []


@pytest.mark.parametrize("after,action", [("prepare", "confirm"), ("prepare", "stop")])
def test_boundaries_before_the_rerun_phase_are_refused(after, action):
    config = settings(**{action: [after]})
    config["execution"].update(start_phase="discover", end_phase="discover")
    refused = normalize_execution(config)
    assert refused.reason_code == "confirm_boundary_unsupported"
    assert refused.details["field"] == f"boundaries.{after}"
