"""Monitor のレイアウトが workspace-layout.js へ委譲されていること（保存・復元・移行・壊れた値）。"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MONITOR_JS = ROOT / "templates" / "ui" / "monitor-module.js"

PRELUDE = """
const w = require('./templates/ui/workspace-layout.js');
const mem = (init = {}) => { const m = {...init}; return {
  getItem: k => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = v; }, removeItem: k => { delete m[k]; }, m }; };
const NEW = 'vulix:workspace-layout:v1';
const OLD = w.LEGACY_MONITOR_KEY;
const make = s => w.createMonitorLayoutController({storage: s, legacyKey: OLD, legacyWidth: 1000});
"""


def node(body: str):
    res = subprocess.run(["node", "-e", PRELUDE + body], cwd=ROOT, check=True, capture_output=True, text=True)
    return json.loads(res.stdout)


def test_monitor_has_no_own_layout_model():
    src = MONITOR_JS.read_text(encoding="utf-8")
    # 二重実装（独自キー・独自プリセット・独自保存）が残っていない。
    for dup in ("vulix:monitor-layout:v1", "const PRESETS", "function savePreferences", "function loadPreferences",
                "function computePaneDimensions", "'browser-focused'", "'log-focused'"):
        assert dup not in src, dup
    assert "createMonitorLayoutController" in src and "VulixWorkspaceLayout" in src
    r = node("const m = require('./templates/ui/monitor-module.js'); console.log(JSON.stringify(Object.keys(m).sort()));")
    assert r == ["createMonitorModule", "sameIdentity"]
    html = (ROOT / "templates" / "dashboard.html").read_text(encoding="utf-8")
    assert html.index('<script src="/ui/workspace-layout.js"></script>') < html.index('<script src="/ui/monitor-module.js"></script>')


def test_legacy_named_preset_migrates_once():
    r = node("""
      const s = mem({[OLD]: JSON.stringify({version:1, preset:'log-focused', leftWidth:520, rightWidth:260,
        collapsed:{left:false, center:false, right:true}, maximized:null})});
      const st = make(s).getState();
      const afterFirst = {old: s.m[OLD] === undefined, saved: JSON.parse(s.m[NEW])};
      s.setItem(OLD, JSON.stringify({version:1, preset:'browser-focused', leftWidth:200, rightWidth:260,
        collapsed:{left:true, center:false, right:false}, maximized:null}));
      const second = make(s).getState();
      console.log(JSON.stringify({st, afterFirst, second, oldGone: s.m[OLD] === undefined}));""")
    assert r["st"]["preset"] == "log_focus" and r["st"]["collapsed"]["inspector"] is True
    assert r["afterFirst"]["old"] is True and r["afterFirst"]["saved"]["preset"] == "log_focus"
    # 新キーがあれば旧キーで上書きしない（移行は 1 回だけ）。旧キーは捨てる。
    assert r["second"]["preset"] == "log_focus" and r["oldGone"] is True


def test_legacy_custom_widths_become_ratios():
    r = node("""
      const s = mem({[OLD]: JSON.stringify({version:1, preset:'custom', leftWidth:300, rightWidth:200,
        collapsed:{left:false, center:false, right:false}, maximized:'center', token:'x'})});
      const st = make(s).getState();
      console.log(JSON.stringify({st, raw: s.m[NEW]}));""")
    st = r["st"]
    assert st["preset"] == "custom" and st["maximized"] == "browser"
    assert abs(st["ratios"]["logs"] - 30) < 1e-6 and abs(st["ratios"]["inspector"] - 20) < 1e-6
    assert abs(sum(st["ratios"].values()) - 100) < 1e-6
    assert "token" not in r["raw"]


def test_broken_values_fall_back_to_default_without_throwing():
    r = node("""
      const out = {};
      for (const [name, init] of Object.entries({
        corruptOld: {[OLD]: '{oops'}, wrongVersionOld: {[OLD]: JSON.stringify({version: 7})},
        arrayOld: {[OLD]: '[1,2]'}, corruptNew: {[NEW]: '{oops'}, nanNew: {[NEW]: JSON.stringify({ratios:{browser:'x', logs:-1}})},
      })) { const s = mem(init); out[name] = [make(s).getState(), s.m[OLD] === undefined]; }
      const throwing = {getItem(){ throw new Error('blocked'); }, setItem(){ throw new Error('blocked'); }, removeItem(){ throw new Error('blocked'); }};
      const c = make(throwing);
      out.throwing = [c.getState(), c.applyPreset('log_focus').preset];
      console.log(JSON.stringify(out));""")
    for name in ("corruptOld", "wrongVersionOld", "arrayOld", "corruptNew", "nanNew"):
        state, old_gone = r[name]
        assert state["preset"] == "standard", name
        assert abs(sum(state["ratios"].values()) - 100) < 1e-6, name
        assert old_gone, name
    assert r["throwing"][0]["preset"] == "standard" and r["throwing"][1] == "log_focus"


def test_custom_preset_survives_reload_and_edge_resize_only_moves_center():
    r = node("""
      const s = mem();
      const c = make(s);
      const before = c.getState().ratios;
      const after = c.resize('logs', 30).ratios;
      const reloaded = make(s).getState();
      console.log(JSON.stringify({before, after, preset: reloaded.preset, logs: reloaded.ratios.logs}));""")
    assert abs(r["after"]["inspector"] - r["before"]["inspector"]) < 1e-6
    assert abs(r["after"]["logs"] - 30) < 1e-6
    assert r["preset"] == "custom" and abs(r["logs"] - 30) < 1e-6


def test_presets_collapse_side_panes_and_aliases_follow_monitor_order():
    r = node("""
      const c = make(mem());
      const b = c.applyPreset('browser_focus');
      const l = c.applyPreset('log_focus');
      const st = c.applyPreset('standard');
      console.log(JSON.stringify({b: b.collapsed, l: l.collapsed, st: st.collapsed,
        alias: ['left','center','right'].map(w.canonicalPane)}));""")
    assert r["b"]["logs"] is True and r["l"]["inspector"] is True
    assert not any(r["st"].values())
    assert r["alias"] == ["logs", "browser", "inspector"]


def test_prototype_names_in_saved_values_fall_back_to_default():
    """保存値に __proto__ / constructor / toString 等が入っても、どのペインも最大化扱いにしない。"""
    r = node("""
      const names = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'];
      const out = Object.create(null);
      for (const k of names) {
        const s = mem({[NEW]: JSON.stringify({maximized: k, preset: k, collapsed: {[k]: true}})});
        const st = make(s).getState();
        out[k] = {maximized: st.maximized, preset: st.preset, collapsed: st.collapsed, alias: w.canonicalPane(k),
          toggled: make(s).toggleMaximize(k).maximized};
      }
      const legacy = mem({[OLD]: JSON.stringify({version: 1, preset: 'custom', leftWidth: 300, rightWidth: 200,
        collapsed: {left: false, center: false, right: false}, maximized: '__proto__'})});
      out.legacy = make(legacy).getState().maximized;
      console.log(JSON.stringify(out));""")
    assert r.pop("legacy") is None
    for name, got in r.items():
        assert got["maximized"] is None, name
        assert got["alias"] is None, name
        assert got["toggled"] is None, name
        assert got["preset"] == "standard", name
        assert got["collapsed"] == {"browser": False, "inspector": False, "logs": False}, name
