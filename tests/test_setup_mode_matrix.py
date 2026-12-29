"""Setup の設定キー × モード（Normal / Agent / Hybrid）の整合を宣言・payload・serve で突き合わせる。

- 宣言（settings_schema の applicable_modes）で対応するキーは payload に載り、非対応キーは載らない。
- payload に載るキーは serve（main.run_serve の run_one_scan）が読む（送っても無視されるキーを作らない）。
- 0 と未入力を区別する（0 は 0 として serve → engine まで届く）。
- 空の検査項目は 3 モードとも既定へ戻らず、serve が開始前に拒否する。
画面の表示・編集可否は tests/test_setup_mode_matrix_e2e.py（実ブラウザ）で見る。
"""
from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

from wscan.settings_schema import ALL_MODES, FIELDS
from wscan.settings_schema import request_keys

ROOT = Path(__file__).resolve().parents[1]

# toggles.<leaf> のうち payload キー名が leaf と異なるもの
TOGGLE_PAYLOAD_KEY = {
    "toggles.community_payloads": "enable_community_payloads",
    "toggles.component_intel": "enable_component_intel",
    "toggles.tls_scan": "enable_tls_scan",
}

# 宣言と payload が一致しない既知の差分（mode, key）→ 理由。空であることが望ましく、増やす場合は理由を書く。
KNOWN_PAYLOAD_GAPS: dict[tuple[str, str], str] = {}

# payload には載るが serve が読まなくてよいキー → 理由。
PAYLOAD_KEYS_NOT_READ_BY_SERVE: dict[str, str] = {}


def payload_key(field_key: str) -> str:
    return TOGGLE_PAYLOAD_KEY.get(field_key, field_key.split(".", 1)[-1])


def _run_node(script: str) -> dict:
    proc = subprocess.run(["node", "-"], input=script, capture_output=True, text=True,
                          check=True, cwd=ROOT)
    return json.loads(proc.stdout)


def _filled_payloads() -> dict[str, dict]:
    """全フィールドへ既定と異なる入力を入れた状態の payload をモード別に作る。"""
    fields = [{k: f[k] for k in ("key", "type", "default", "constraints")} for f in FIELDS]
    script = """
const m = require('./templates/ui/setup-module.js');
const fields = %s;
const ids = m.KEY_TO_ID_MAP;
const values = {cfgInputUrl: 'http://t.example'};
const toggles = {};
for (const f of fields) {
  const k = f.key;
  if (k.startsWith('toggles.')) { toggles[k.slice(8)] = !f.default; continue; }
  const id = ids[k];
  if (!id) continue;
  if (f.constraints && f.constraints.enum) { values[id] = f.constraints.enum.find((e) => e !== f.default); continue; }
  if (f.type === 'integer') values[id] = '7';
  else if (f.type === 'number') values[id] = '12.5';
  else values[id] = 'sample_' + k;
}
values[ids.headers] = 'X-A: b';
values[ids.allowed_hours] = 'Mon-Fri 22:00-06:00';
values[ids.forbidden_hours] = 'Sat 00:00-06:00';
values[ids.llm] = 'openai_compatible';
values[ids.openai_base_url] = 'http://llm.example/v1';
const out = {};
for (const mode of ['normal', 'agent', 'hybrid']) {
  out[mode] = m.buildScanPayload(mode, {
    values: Object.assign({}, values), toggles: Object.assign({}, toggles), checks: ['xss'],
    flows: [{name: 'f', steps: [{}]}], accounts: [{username: 'u', password: 'p'}],
  });
}
console.log(JSON.stringify(out));
""" % json.dumps(fields)
    return _run_node(script)


def _setup_payload_applicable(field: dict, mode: str) -> bool:
    """Scan Setup フォームに露出する項目（ui_exposed=True）かつ対象モードの項目だけ payload に載る。"""
    if not field.get("ui_exposed", True):
        return False
    return mode in field["applicable_modes"]


def test_payload_keys_follow_declared_applicable_modes():
    payloads = _filled_payloads()
    problems = []
    for mode in ALL_MODES:
        sent = set(payloads[mode])
        for field in FIELDS:
            key, pkey = field["key"], payload_key(field["key"])
            applicable = _setup_payload_applicable(field, mode)
            if applicable and pkey not in sent and (mode, key) not in KNOWN_PAYLOAD_GAPS:
                problems.append(f"{mode}: 対応キー {key} が payload に無い")
            if not applicable and pkey in sent and (mode, key) not in KNOWN_PAYLOAD_GAPS:
                kind = "非公開キー" if not field.get("ui_exposed", True) else "非対応キー"
                problems.append(f"{mode}: {kind} {key} が payload に混入")
    assert problems == []
    # 既知差分が解消済みなら表から外す（腐らせない）
    for (mode, key) in KNOWN_PAYLOAD_GAPS:
        field = next(f for f in FIELDS if f["key"] == key)
        applicable = _setup_payload_applicable(field, mode)
        assert (payload_key(key) in payloads[mode]) != applicable, f"解消済みの既知差分: {(mode, key)}"


def test_every_payload_key_is_declared():
    declared = {payload_key(f["key"]) for f in FIELDS}
    payloads = _filled_payloads()
    undeclared = {mode: sorted(set(p) - declared) for mode, p in payloads.items()}
    assert undeclared == {m: [] for m in ALL_MODES}


def _serve_read_keys() -> set[str]:
    """run_one_scan が cfg から読むキー（cfg.get / cfg[...] / "k" in cfg）、宣言を通じて読むキー、整数設定の表。"""
    tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8"))
    keys: set[str] = request_keys()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "_SERVE_INT_DEFAULTS" for t in node.targets):
            keys |= {k.value for k in node.value.keys if isinstance(k, ast.Constant)}
        if not (isinstance(node, ast.AsyncFunctionDef) and node.name == "run_one_scan"):
            continue
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "get"
                    and isinstance(sub.func.value, ast.Name) and sub.func.value.id == "cfg"
                    and sub.args and isinstance(sub.args[0], ast.Constant)):
                keys.add(sub.args[0].value)
            elif (isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and sub.value.id == "cfg"
                  and isinstance(sub.slice, ast.Constant)):
                keys.add(sub.slice.value)
            elif (isinstance(sub, ast.Compare) and isinstance(sub.left, ast.Constant)
                  and any(isinstance(c, ast.Name) and c.id == "cfg" for c in sub.comparators)):
                keys.add(sub.left.value)
    return keys


def test_every_payload_key_is_read_by_serve():
    read = _serve_read_keys()
    assert {"depth", "checks", "agent_max_steps"} <= read  # 抽出自体が壊れていないことの確認
    unread = {}
    for mode, payload in _filled_payloads().items():
        missing = sorted(k for k in payload if k not in read and k not in PAYLOAD_KEYS_NOT_READ_BY_SERVE)
        if missing:
            unread[mode] = missing
    assert unread == {}


# ── 0 と未入力の区別 ─────────────────────────────────────────────

# (mode, payload key, 入力欄 id, 空欄時の期待: 既定値 or None=キーを送らない)
ZERO_VS_BLANK = [
    ("normal", "depth", "cfgDepth", 2),
    ("normal", "max_forms", "cfgMaxForms", 50),
    ("normal", "concurrency", "cfgConcurrency", 1),
    ("normal", "max_payloads", "cfgMaxPayloads", 0),
    ("normal", "auto_register_count", "cfgAutoRegisterCount", 2),
    ("normal", "llm_max_retries", "cfgLlmMaxRetries", None),
    ("hybrid", "depth", "cfgDepth", 2),
    ("hybrid", "max_forms", "cfgMaxForms", 50),
    ("hybrid", "auto_register_count", "cfgAutoRegisterCount", 2),
    ("hybrid", "hybrid_max_steps", "hybridMaxSteps", 30),
    ("hybrid", "llm_max_retries", "cfgLlmMaxRetries", None),
    ("agent", "agent_max_steps", "agentMaxSteps", 50),
]


def test_zero_is_sent_as_zero_and_blank_means_default():
    cases = [{"mode": m, "key": k, "id": i} for m, k, i, _ in ZERO_VS_BLANK]
    script = """
const m = require('./templates/ui/setup-module.js');
const out = [];
for (const c of %s) {
  const base = {cfgInputUrl: 'http://t.example'};
  const zero = m.buildScanPayload(c.mode, {values: Object.assign({[c.id]: '0'}, base), checks: ['xss']});
  const blank = m.buildScanPayload(c.mode, {values: Object.assign({[c.id]: ''}, base), checks: ['xss']});
  out.push({zero: zero[c.key], blank: blank[c.key], blankHasKey: c.key in blank});
}
console.log(JSON.stringify(out));
""" % json.dumps(cases)
    results = _run_node(script)
    for (mode, key, _id, default), res in zip(ZERO_VS_BLANK, results):
        assert res["zero"] == 0, f"{mode}.{key}: 0 が {res['zero']!r} に化けた"
        if default is None:
            assert not res["blankHasKey"], f"{mode}.{key}: 空欄は送らない（serve が設定値を使う）"
        else:
            assert res["blank"] == default, f"{mode}.{key}: 空欄の既定値"


# ── serve が 0 と空の検査項目を扱う（engine 実効値） ───────────────

def _run_serve_with(monkeypatch, tmp_path, scan_data: dict) -> dict:
    """run_serve に scan_data を 1 回だけ投入し、偽 engine が受け取った kwargs と状態を返す。"""
    import uvicorn
    import main
    from wscan.monitor import MonitorServer

    seen = {"scan": [], "agent": [], "status": []}
    done = asyncio.Event()
    server_ref: list = []
    submitted = False

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    async def awaiting(monitor):
        nonlocal submitted
        if not submitted:
            submitted = True
            monitor.scan_request_data = scan_data
            monitor.scan_request_event.set()
        else:
            if server_ref:
                server_ref[0].should_exit = True
            done.set()

    class FakeScanEngine:
        def __init__(self, **kwargs):
            seen["scan"].append(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            return

        def _terminal_status(self):
            return "done"

    class FakeAgentEngine:
        def __init__(self, **kwargs):
            seen["agent"].append(kwargs)
            self.output_dir = tmp_path

        async def run(self):
            return MagicMock(error=None, success=True, findings=[], harness_status="done", coverage_gaps=[])

    original_status = MonitorServer.emit_status

    async def capture_status(self, message, state="running"):
        seen["status"].append((message, state))
        return await original_status(self, message, state)

    monkeypatch.setattr(MonitorServer, "_settings_path", lambda self: tmp_path / "settings.json")
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "emit_status", capture_status)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgentEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "0"])
    args = main.parse_args()
    asyncio.run(asyncio.wait_for(main.run_serve(args), timeout=10))
    seen["terminal"] = getattr(args, "_scan_terminal_status", None)
    return seen


def test_serve_passes_zero_values_to_engine(tmp_path, monkeypatch):
    seen = _run_serve_with(monkeypatch, tmp_path, {
        "url": "http://fixture.test/", "llm": "none", "checks": ["xss"],
        "depth": 0, "max_forms": 0, "auto_register_count": 0, "max_payloads": 0,
        "navigation_retries": 0, "llm_max_retries": 0,
    })
    assert len(seen["scan"]) == 1
    kw = seen["scan"][0]
    for key in ("depth", "max_forms", "auto_register_count", "max_payloads",
                "navigation_retries", "llm_max_retries"):
        assert kw[key] == 0, f"{key}: 0 が engine に {kw[key]!r} で届いた"


def test_serve_passes_zero_agent_steps_to_agent_engine(tmp_path, monkeypatch):
    seen = _run_serve_with(monkeypatch, tmp_path, {
        "url": "http://fixture.test/", "llm": "none", "agent_mode": True,
        "checks": ["xss"], "agent_max_steps": 0,
    })
    assert len(seen["agent"]) == 1
    assert seen["agent"][0]["max_steps"] == 0


@pytest.mark.parametrize("extra", [{}, {"agent_mode": True}, {"hybrid_mode": True}])
def test_serve_rejects_empty_checks_in_every_mode_without_defaulting(tmp_path, monkeypatch, extra):
    seen = _run_serve_with(monkeypatch, tmp_path, {
        "url": "http://fixture.test/", "llm": "none", "checks": [], **extra,
    })
    assert seen["terminal"] == "failed"
    assert seen["scan"] == [] and seen["agent"] == []
    assert ("検査項目が1つも選択されていないためスキャンを開始できません。", "error") in seen["status"]


def test_agent_engine_keeps_empty_checks_instead_of_defaulting():
    from wscan.agent_engine import AgentEngine
    assert AgentEngine(url="http://fixture.test/", checks=[]).checks == []
    assert AgentEngine(url="http://fixture.test/").checks  # 引数省略（CLI 既定）は従来どおり既定
