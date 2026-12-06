"""Deterministic Node-backed tests for workspace layout and deep-link helpers."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent

PRELUDE = """
const w = require('./templates/ui/workspace-layout.js');
class El {
  constructor(tag, doc) { this.tagName = tag; this.ownerDocument = doc; this.children = []; this._text = ''; this.className = ''; this.attrs = {};
    const self = this; this.classList = { add(c) { self.className += ' ' + c; } }; }
  appendChild(c) { this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); }
  get firstChild() { return this.children[0] || null; }
  setAttribute(k, v) { this.attrs[k] = v; }
  set textContent(v) { this._text = v; }
  get textContent() { return this._text; }
}
const doc = { createElement: t => new El(t, doc) };
const walk = (e, out = []) => { out.push(e); e.children.forEach(c => walk(c, out)); return out; };
const mem = () => { const m = {}; return { getItem: k => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = v; }, m }; };
const sum = r => r.browser + r.inspector + r.logs;
"""


def node(body: str):
    expr = PRELUDE + body
    result = subprocess.run(["node", "-e", expr], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def test_presets_normalized():
    r = node("""
      const c = w.createMonitorLayoutController();
      const out = {};
      for (const p of ['standard','browser_focus','log_focus']) { const s = c.applyPreset(p); out[p] = [s.preset, sum(s.ratios)]; }
      console.log(JSON.stringify(out));""")
    for name, (preset, total) in r.items():
        assert preset == name and abs(total - 100) < 1e-6


def test_resize_clamps_invalid():
    r = node("""
      const c = w.createMonitorLayoutController();
      const res = [];
      for (const v of [NaN, Infinity, -5, true, '40', 9999, 0]) { const s = c.resize('browser', v); res.push([sum(s.ratios), Math.min(...Object.values(s.ratios)), s.ratios.browser]); }
      console.log(JSON.stringify(res));""")
    for total, mn, _ in r:
        assert abs(total - 100) < 1e-6 and mn > 5
    assert r[0][2] == r[1][2] == r[2][2] == r[3][2] == r[4][2]
    assert r[5][2] <= 70


def test_maximize_and_collapse():
    r = node("""
      const c = w.createMonitorLayoutController();
      let s = c.toggleMaximize('logs'); const a = s.maximized;
      s = c.toggleMaximize('logs'); const b = s.maximized;
      c.toggleCollapse('browser'); s = c.toggleCollapse('inspector');
      const both = [s.collapsed.browser, s.collapsed.inspector];
      s = c.toggleCollapse('logs');
      console.log(JSON.stringify({a, b, both, logs: s.collapsed.logs}));""")
    assert r == {"a": "logs", "b": None, "both": [True, True], "logs": False}


def test_keyboard_resize():
    r = node("""
      const c = w.createMonitorLayoutController();
      const start = c.getState().ratios.browser;
      const right = c.keyboardResize('browser', 'ArrowRight').ratios.browser;
      const left = c.keyboardResize('browser', 'ArrowLeft').ratios.browser;
      const home = c.keyboardResize('browser', 'Home').ratios.browser;
      const end = c.keyboardResize('browser', 'End').ratios.browser;
      console.log(JSON.stringify({start, right, left, home, end}));""")
    assert r["right"] > r["start"] and abs(r["left"] - r["start"]) < 1e-6
    assert 15.9 < r["home"] < 17 and 60 < r["end"] <= 70


def test_persistence_allowlist_and_corrupt():
    r = node("""
      const s = mem();
      w.saveLayoutPreference(s, {preset:'log_focus', token:'x', cookie:'c', scanState:'done', confirmed:true, password:'p', auth:'a', activeTab:'t', filters:{sev:'high'}});
      const raw = s.m['vulix:workspace-layout:v1'];
      const loaded = w.loadLayoutPreference(s);
      const bad = mem(); bad.setItem('vulix:workspace-layout:v1', '{oops');
      const bs = w.loadLayoutPreference(bad);
      const none = w.loadLayoutPreference({getItem(){ throw new Error('x'); }});
      console.log(JSON.stringify({raw, preset: loaded.preset, badPreset: bs.preset, nonePreset: none.preset}));""")
    for bad in ("token", "cookie", "scanState", "confirmed", "password", "auth"):
        assert bad not in r["raw"]
    assert r["preset"] == "log_focus" and r["badPreset"] == "standard" and r["nonePreset"] == "standard"


def test_deep_link_round_trip():
    r = node("""
      const input = {view:'crawl', scanId:'s1', nodeId:'n:2', actionId:'a-4'};
      const h = w.buildWorkspaceDeepLink(input);
      console.log(JSON.stringify({h, p: w.parseWorkspaceDeepLink(h), hist: w.restoreWorkspaceHistory({hash: h})}));""")
    assert r["h"] == "#/crawl?scan=s1&node=n%3A2&action=a-4"
    assert r["p"] == {"view": "crawl", "scanId": "s1", "nodeId": "n:2", "actionId": "a-4"}
    assert r["hist"]["view"] == "crawl" and r["hist"]["nodeId"] == "n:2"


def test_deep_link_rejects_unsafe():
    r = node("""
      const bad = ['#/evil', '#/javascript:alert(1)', '#/crawl?nodeId=<script>', '#/crawl?nodeId=..%2Fx', '#/crawl?nodeId=a..b',
        '#/crawl?nodeId=' + 'a'.repeat(129), '#/crawl?nodeId=javascript:x', '#/crawl?nodeId=a b', '#/crawl?foo=1', '#/crawl?nodeId=1&nodeId=2', '#/crawl?nodeId=a%00b'];
      console.log(JSON.stringify({parsed: bad.map(w.parseWorkspaceDeepLink), built: w.buildWorkspaceDeepLink({view:'crawl', nodeId:'<img onerror=1>'})}));""")
    assert all(p is None for p in r["parsed"]) and r["built"] == ""


def test_crawl_renderer_textcontent_only():
    r = node("""
      const c = new El('div', doc);
      const xss = '<script>alert(1)</script>';
      w.renderCrawlNodeCrossLinks(c, {url:'https://x/' + xss, inputs:['<img onerror=1>'], actions:[{id:'a1', label:xss}],
        findings:[{id:'f1', label:'<img src=x onerror=1>'}], traffic:[{id:'t1', url:xss}]}, {scanId:'s1'});
      const all = walk(c);
      const hrefs = all.filter(e => e.href).map(e => e.href);
      console.log(JSON.stringify({texts: all.map(e => e.textContent), hrefs, tags: all.map(e => e.tagName)}));""")
    assert any("<script>" in t for t in r["texts"])
    assert "script" not in r["tags"] and "img" not in r["tags"]
    assert any(h.startswith("#/findings") for h in r["hrefs"]) and any(h.startswith("#/traffic") for h in r["hrefs"])


def test_missing_data_disabled_with_reason():
    r = node("""
      const c = new El('div', doc);
      w.renderCrawlNodeCrossLinks(c, {url:'https://x', findings:[{label:'no id'}]});
      const all = walk(c);
      console.log(JSON.stringify({texts: all.map(e => e.textContent), hrefs: all.filter(e => e.href).length,
        disabled: all.filter(e => e.attrs['aria-disabled'] === 'true').length}));""")
    assert any("unavailable" in t.lower() for t in r["texts"])
    assert r["hrefs"] == 0 and r["disabled"] == 1
    assert not any("confirmed" in t.lower() for t in r["texts"])


def test_empty_or_disconnected_state_not_forged():
    r = node("""
      const c = new El('div', doc);
      w.renderCrawlNodeCrossLinks(c, null);
      const texts = walk(c).map(e => e.textContent).join(' ').toLowerCase();
      console.log(JSON.stringify({texts, none: w.restoreWorkspaceHistory({hash: ''}), bad: w.restoreWorkspaceHistory(null)}));""")
    assert "completed" not in r["texts"] and "confirmed" not in r["texts"]
    assert r["none"] is None and r["bad"] is None


def test_long_values_have_wrapping_css():
    css = (ROOT / "templates/ui/components.css").read_text(encoding="utf-8")
    assert ".crawl-cross-links-url" in css and "overflow-wrap: anywhere" in css
    r = node("""
      const c = new El('div', doc);
      w.renderCrawlNodeCrossLinks(c, {url:'https://x/' + 'a'.repeat(5000), inputs:[]});
      console.log(JSON.stringify(walk(c).filter(e => e.className.includes('crawl-cross-links-url')).length));""")
    assert r == 1


def test_app_html_loads_script_once():
    html = (ROOT / "templates/app.html").read_text(encoding="utf-8")
    assert html.count('<script src="/ui/workspace-layout.js"></script>') == 1
    assert html.index("workspace-layout.js") < html.index("app-entry.js")


def test_no_dynamic_html_in_module():
    src = (ROOT / "templates/ui/workspace-layout.js").read_text(encoding="utf-8")
    for token in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert token not in src


def test_canonical_links_per_view_and_aliases():
    r = node("""
      const f = w.buildWorkspaceDeepLink({view:'findings', scanId:'s1', findingId:'f1'});
      const tr = w.buildWorkspaceDeepLink({view:'traffic', scanId:'s1', trafficId:'e1'});
      const wrongView = w.buildWorkspaceDeepLink({view:'findings', scanId:'s1', nodeId:'n1'});
      const alias = w.parseWorkspaceDeepLink('#/findings?scanId=s1&findingId=f1');
      const mixedDup = w.parseWorkspaceDeepLink('#/findings?scan=s1&scanId=s2');
      const unknown = w.parseWorkspaceDeepLink('#/crawl?scan=s1&url=x');
      console.log(JSON.stringify({f, tr, wrongView, alias, p: w.parseWorkspaceDeepLink(tr), mixedDup, unknown}));""")
    assert r["f"] == "#/findings?scan=s1&finding=f1"
    assert r["tr"] == "#/traffic?scan=s1&entry=e1"
    assert r["wrongView"] == ""
    assert r["alias"] == {"view": "findings", "scanId": "s1", "findingId": "f1"}
    assert r["p"] == {"view": "traffic", "scanId": "s1", "trafficId": "e1"}
    assert r["mixedDup"] is None and r["unknown"] is None


def test_app_entry_parse_route_accepts_built_links():
    # parseRoute is internal to app-entry.js; extract it and evaluate against built links.
    r = node("""
      const fs = require('fs');
      const src = fs.readFileSync('./templates/ui/app-entry.js', 'utf8');
      const start = src.indexOf('function parseRoute');
      let depth = 0, i = src.indexOf('{', start);
      const bodyStart = i;
      for (; i < src.length; i++) { if (src[i] === '{') depth++; if (src[i] === '}' && --depth === 0) break; }
      const parseRoute = new Function('global', src.slice(start, i + 1) + '; return parseRoute;')({VulixWorkspaceLayout: w});
      const links = [
        w.buildWorkspaceDeepLink({view:'crawl', scanId:'s1', nodeId:'n1'}),
        w.buildWorkspaceDeepLink({view:'findings', scanId:'s1', findingId:'f1'}),
        w.buildWorkspaceDeepLink({view:'traffic', scanId:'s1', trafficId:'e1'}),
        w.buildWorkspaceDeepLink({view:'crawl', scanId:'s1', nodeId:'n1', actionId:'a1'}),
      ];
      const act = parseRoute(links[3]);
      const noHelper = new Function('global', src.slice(start, i + 1) + '; return parseRoute;')({});
      console.log(JSON.stringify({ok: links.map(l => !!parseRoute(l)), act, bad: [parseRoute('#/crawl?scan=s1&action=a b'), parseRoute('#/findings?scan=s1&action=a1'), parseRoute('#/crawl?scan=s1&action=a..b')], bare: !!noHelper(links[3])}));""")
    assert r["ok"] == [True] * 4
    assert r["act"]["actionId"] == "a1" and r["act"]["nodeId"] == "n1"
    assert r["bad"] == [None, None, None] and r["bare"] is True


def test_filters_allowlist_and_no_pollution():
    r = node("""
      const s = mem();
      const filters = JSON.parse('{"token":"secret","confirmed":true,"__proto__":{"polluted":true},"search":"ok","nested":{"a":1},"severity":{"x":1},"api_key":"k","method":"GET"}');
      w.saveLayoutPreference(s, {filters});
      const loaded = w.loadLayoutPreference(s);
      const c = w.createMonitorLayoutController({storage: s});
      console.log(JSON.stringify({raw: s.m['vulix:workspace-layout:v1'], f: loaded.filters, polluted: ({}).polluted === undefined,
        proto: Object.getPrototypeOf(JSON.parse(s.m['vulix:workspace-layout:v1']).filters) === Object.prototype,
        ctl: c.setPreference('filters', filters).filters}));""")
    assert r["f"] == {"search": "ok", "method": "GET"} and r["ctl"] == r["f"]
    for bad in ("token", "confirmed", "polluted", "nested", "api_key"):
        assert bad not in r["raw"]
    assert r["polluted"]


def test_clamp_ratios_strictly_within_bounds():
    r = node("""
      const cases = [{browser:70, inspector:16, logs:12}, {browser:1000, inspector:1000, logs:1000}, {browser:0, inspector:0, logs:0},
        {browser:70, inspector:68, logs:60}, {browser:16, inspector:16, logs:12}, {browser:NaN, inspector:5, logs:-1}];
      console.log(JSON.stringify(cases.map(c => { const o = w.clampRatios(c); return {o, total: sum(o)}; })));""")
    bounds = {"browser": (16, 70), "inspector": (16, 68), "logs": (12, 60)}
    for case in r:
        assert abs(case["total"] - 100) < 1e-6
        for pane, (lo, hi) in bounds.items():
            assert lo - 1e-9 <= case["o"][pane] <= hi + 1e-9


def test_all_collapsed_never_persisted_or_loaded():
    r = node("""
      const s = mem();
      const all = {browser:true, inspector:true, logs:true};
      w.saveLayoutPreference(s, {collapsed: all});
      const saved = JSON.parse(s.m['vulix:workspace-layout:v1']).collapsed;
      s.setItem('vulix:workspace-layout:v1', JSON.stringify({collapsed: all}));
      const loaded = w.loadLayoutPreference(s).collapsed;
      const c = w.createMonitorLayoutController({storage: s});
      console.log(JSON.stringify({saved, loaded, ctl: c.setPreference('collapsed', all).collapsed}));""")
    for state in r.values():
        assert not all(state.values())


def test_actions_link_to_crawl_not_traffic_entry():
    r = node("""
      const c = new El('div', doc);
      w.renderCrawlNodeCrossLinks(c, {id:'n1', actions:[{id:'a1'}], traffic:[{entryId:'e9'}], findings:[{findingId:'f2'}]}, {scanId:'s1'});
      console.log(JSON.stringify(walk(c).filter(e => e.href).map(e => e.href)));""")
    assert r == ["#/crawl?scan=s1&node=n1&action=a1", "#/findings?scan=s1&finding=f2", "#/traffic?scan=s1&entry=e9"] or sorted(r) == sorted(
        ["#/crawl?scan=s1&node=n1&action=a1", "#/findings?scan=s1&finding=f2", "#/traffic?scan=s1&entry=e9"])
    assert not any("entry=a1" in h for h in r)


def test_app_entry_consumes_workspace_layout():
    src = (ROOT / "templates/ui/app-entry.js").read_text(encoding="utf-8")
    assert "global.VulixWorkspaceLayout" in src and "validId" in src
    html = (ROOT / "templates/app.html").read_text(encoding="utf-8")
    assert html.index("workspace-layout.js") < html.index("app-entry.js")


def test_action_rejected_outside_crawl():
    r = node("""
      console.log(JSON.stringify([
        w.parseWorkspaceDeepLink('#/traffic?scan=s1&action=a1'),
        w.parseWorkspaceDeepLink('#/findings?scan=s1&action=a1'),
        w.buildWorkspaceDeepLink({view:'traffic', scanId:'s1', actionId:'a1'}),
        w.buildWorkspaceDeepLink({view:'crawl', scanId:'s1', actionId:'a1'}),
      ]));""")
    assert r[:3] == [None, None, ""] and r[3] == "#/crawl?scan=s1&action=a1"
