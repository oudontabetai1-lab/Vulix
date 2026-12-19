"""画面横断の表示契約（Node・合成データのみ）。

同じ正本（バックエンドのイベント列と scan_snapshot）を、配送条件の違う複数の画面へ流し、
requests 件数・finding 件数・phase・coverage（計画に対する進捗）が全画面で一致することを確かめる。
重複・順序逆転・取りこぼし・別 scan の混入・切断後の再接続は、既存の単調ガードと
snapshot による再同期で吸収される前提を検証する。
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def _node(script: str):
    node = shutil.which("node")
    assert node, "Node.js is required for UI contract tests"
    proc = subprocess.run([node, "-"], input=script, capture_output=True, text=True, check=True, cwd=ROOT)
    return json.loads(proc.stdout)


SIMULATION = r"""
const sc = require('./templates/ui/state-consistency.js');
const sp = require('./templates/ui/scan-presentation.js');
require('./templates/ui/history-labels.js');
require('./templates/ui/summary-modules.js'); const sm = globalThis.VulixSummaryModules;

const SCAN = 'scan-a';
const OTHER = 'scan-b';
// バックエンド: イベントを発行し、その時点の正本 snapshot を返せる。
const backend = { seq: 0, requests: 0, findings: 0, phase: 'crawl', progress: { current: 0, total: 40, phase: 'crawl', unit: 'field', total_known: true }, events: [] };
function emit(type, data) {
  backend.seq += 1;
  if (type === 'request') backend.requests += 1;
  if (type === 'finding') backend.findings += 1;
  if (type === 'phase') backend.phase = data.phase;
  if (type === 'progress') backend.progress = Object.assign({}, data);
  const ev = { type, scan_id: SCAN, sequence: backend.seq, event_id: `e${backend.seq}`, data: Object.assign({}, data || {}) };
  backend.events.push(ev);
  return ev;
}
function snapshot() {
  return { type: 'scan_snapshot', scan_id: SCAN, sequence: backend.seq, data: {
    scan_id: SCAN, status: 'scanning', phase: backend.phase, progress: Object.assign({}, backend.progress),
    requests_count: backend.requests, findings_count: backend.findings } };
}

// 画面: ガード + phase / progress の投影。届いたイベントは同じ規則で処理する。
function makeScreen(name) {
  const guard = sc.createMonotonicScanStateGuard({ scanId: SCAN });
  const screen = { name, guard, phase: '', progress: null, resyncs: 0, overCount: false };
  screen.apply = (snap) => {
    guard.applySnapshot(snap);
    screen.phase = snap.data.phase;
    screen.progress = Object.assign({}, snap.data.progress);
    screen.resyncs += 1;
  };
  screen.deliver = (ev) => {
    const res = guard.evaluate(ev);
    if (res.action === 'resync_required') { screen.apply(snapshot()); return; }
    if (res.action !== 'process') return;
    if (ev.type === 'phase') screen.phase = ev.data.phase;
    if (ev.type === 'progress') screen.progress = Object.assign({}, ev.data);
    const m = guard.getState().metrics;
    if (m.requestsCount > backend.requests || m.findingsCount > backend.findings) screen.overCount = true;
  };
  return screen;
}

// 配送条件: 画面ごとに違う壊れ方をさせる。
const screens = {
  monitor: makeScreen('monitor'),          // 順序どおり
  findings: makeScreen('findings'),        // すべて二重に届く（worker の再送）
  traffic: makeScreen('traffic'),          // 別 scan のイベントが混ざる
  history: makeScreen('history'),          // 一部を取りこぼす
  crawl: makeScreen('crawl'),              // 隣り合うイベントが入れ替わる
  portal: makeScreen('portal'),            // 途中で切断し、再接続で snapshot を受ける
};
for (const s of Object.values(screens)) s.apply(snapshot());

const plan = [];
for (let i = 0; i < 12; i += 1) plan.push(['request', {}]);
plan.push(['phase', { phase: 'attack' }]);
for (let i = 1; i <= 20; i += 1) {
  plan.push(['request', {}]);
  if (i % 4 === 0) plan.push(['finding', { severity: 'high' }]);
  if (i % 5 === 0) plan.push(['progress', { current: i, total: 40, phase: 'attack', unit: 'field', total_known: true }]);
}
plan.push(['phase', { phase: 'verify' }]);
plan.push(['progress', { current: 31, total: 40, phase: 'verify', unit: 'field', total_known: true }]);

let held = null; // crawl 画面で入れ替える 1 件
let otherSeq = 0;
plan.forEach(([type, data], index) => {
  const ev = emit(type, data);
  screens.monitor.deliver(ev);
  screens.findings.deliver(ev); screens.findings.deliver(Object.assign({}, ev));
  otherSeq += 1;
  screens.traffic.deliver({ type: 'request', scan_id: OTHER, sequence: otherSeq, event_id: `o${otherSeq}`, data: {} });
  screens.traffic.deliver({ type: 'finding', scan_id: OTHER, sequence: otherSeq + 1000, event_id: `of${otherSeq}`, data: {} });
  screens.traffic.deliver(ev);
  if (index % 7 !== 3) screens.history.deliver(ev);
  if (index % 6 === 1 && !held) { held = ev; } else { screens.crawl.deliver(ev); if (held) { screens.crawl.deliver(held); held = null; } }
  if (index < 10 || index > 18) screens.portal.deliver(ev);
  else if (index === 18) screens.portal.apply(snapshot()); // 再接続
});
if (held) { screens.crawl.deliver(held); held = null; }
// 最後に取りこぼした画面も、次に届く snapshot（再接続・定期 resync）で追いつく。
for (const s of Object.values(screens)) if (s.guard.getState().needsResync || s.guard.getState().lastSequence !== backend.seq) s.apply(snapshot());

function view(s) {
  const st = s.guard.getState();
  const canonical = sc.classifyCanonicalProgress({ status: 'scanning', progress: s.progress,
    requests_count: st.metrics.requestsCount, findings_count: st.metrics.findingsCount });
  const shown = sp.describeProgress({ progress: s.progress, percent: canonical.percent, execState: 'running' });
  return {
    requests: st.metrics.requestsCount,
    findings: st.metrics.findingsCount,
    phase: s.phase,
    coverage: { planned: canonical.plannedUnits, completed: canonical.completedUnits, percent: canonical.percent, mode: canonical.mode },
    completionState: canonical.completionState,
    findingsDisposition: canonical.findingsDisposition,
    statusBar: shown,
    // 履歴・ポータルの「検出」列は一覧 API の findings_count を同じ関数で表示する。
    historyCell: sm.knownCount(st.metrics.findingsCount),
  };
}
const views = {};
for (const [k, s] of Object.entries(screens)) views[k] = view(s);
const snap = snapshot();
console.log(JSON.stringify({
  views,
  canonical: { requests: backend.requests, findings: backend.findings, phase: backend.phase,
    historyCell: sm.knownCount(snap.data.findings_count) },
  overCount: Object.fromEntries(Object.entries(screens).map(([k, s]) => [k, s.overCount])),
  resyncs: Object.fromEntries(Object.entries(screens).map(([k, s]) => [k, s.resyncs])),
  audit: Object.fromEntries(Object.entries(screens).map(([k, s]) => [k, s.guard.getState().audit])),
}));
"""


def test_same_source_yields_same_values_on_every_screen():
    out = _node(SIMULATION)
    views = out["views"]
    canonical = out["canonical"]
    reference = views["monitor"]
    for name, shown in views.items():
        assert shown == reference, (name, shown, reference)
    assert reference["requests"] == canonical["requests"] == 32
    assert reference["findings"] == canonical["findings"] == 5
    assert reference["phase"] == canonical["phase"] == "verify"
    assert reference["historyCell"] == canonical["historyCell"] == "5"
    # coverage は計画（入力欄）に対する進捗で、requests などの活動量からは作らない。
    assert reference["coverage"]["planned"] == 40 and reference["coverage"]["completed"] == 31
    assert reference["completionState"] == "in_progress"
    assert reference["findingsDisposition"] == "findings_present_incomplete"
    assert "verify: 処理済み 31 / 40 入力欄" in reference["statusBar"]["basis"]


def test_no_screen_ever_double_counts_or_mixes_scans():
    out = _node(SIMULATION)
    assert not any(out["overCount"].values()), out["overCount"]
    audit = out["audit"]
    assert audit["findings"]["droppedDuplicate"] > 0
    assert audit["traffic"]["droppedCrossScan"] > 0
    assert audit["history"]["sequenceGaps"] > 0
    assert audit["crawl"]["droppedOutOfOrder"] > 0
    # 取りこぼし・入れ替わり・切断の画面だけが snapshot で追いつく（初期の 1 回を除く）。
    resyncs = out["resyncs"]
    assert resyncs["monitor"] == resyncs["findings"] == resyncs["traffic"] == 1
    assert resyncs["history"] > 1 and resyncs["crawl"] > 1 and resyncs["portal"] > 1


def test_unknown_denominator_is_indeterminate_on_every_screen():
    """総数が未確定なら、どの画面も % を確定値にしない。"""
    out = _node(r"""
const sc = require('./templates/ui/state-consistency.js');
const sp = require('./templates/ui/scan-presentation.js');
const progress = { current: 12, total: 30, phase: 'attack', unit: 'field', total_known: false };
const c = sc.classifyCanonicalProgress({ status: 'scanning', progress, requests_count: 500 });
const d = sp.describeProgress({ progress, percent: c.percent, execState: 'running' });
console.log(JSON.stringify({ mode: c.mode, percent: c.percent, shown: d }));
""")
    assert out["mode"] == "indeterminate" and out["percent"] is None
    assert out["shown"]["percent"] == "" and "分母不明" in out["shown"]["basis"]


def test_resync_prompt_marks_stale_values_as_not_final():
    out = _node(r"""
const sp = require('./templates/ui/scan-presentation.js');
const now = 100000;
const cases = [
  ['running', 'connected', now - 1000],
  ['running', 'connected', now - 31000],
  ['running', 'reconnecting', now - 1000],
  ['running', 'disconnected', now - 1000],
  ['running', 'auth_required', now - 1000],
  ['done', 'disconnected', now - 1000],
  ['running', 'connected', null],
].map(([execState, connection, lastEventAt]) => {
  const f = sp.deriveFreshness({ execState, connection, lastEventAt, now });
  return sp.deriveResyncPrompt({ freshness: f.freshness, reason: f.reason, connection });
});
console.log(JSON.stringify(cases));
""")
    shown = [c["show"] for c in out]
    # fresh / 再ログイン必要 / 終了済み snapshot / 未受信 では促さない。
    assert shown == [False, True, True, True, False, False, False]
    assert "更新が止まっています" in out[1]["note"] and "接続が切れています" in out[2]["note"]
    assert all("確定ではありません" in c["note"] for c in out if c["show"])


def test_rest_snapshot_screens_state_when_values_were_fetched():
    out = _node(r"""
require('./templates/ui/history-labels.js');
require('./templates/ui/summary-modules.js'); const sm = globalThis.VulixSummaryModules;
const at = new Date(2026, 0, 2, 13, 4, 5);
console.log(JSON.stringify({
  running: sm.fetchedAtNote(at, true), idle: sm.fetchedAtNote(at, false), bad: sm.fetchedAtNote(new Date('x'), false),
  states: ['scanning', 'aborting', 'paused', 'done', 'incomplete', '', null].map((s) => sm.isRunning(s === null ? null : { status: s })),
}));
""")
    assert out["idle"] == "13:04:05 時点の値"
    assert out["running"].startswith("13:04:05 時点の値") and "更新" in out["running"]
    assert out["bad"] == "不明 時点の値"
    assert out["states"] == [True, True, True, False, False, False, False]
