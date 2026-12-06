"""Browser-independent contracts for result navigation and findings states."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]
SUMMARY_JS = ROOT / "templates/ui/summary-modules.js"
FINDINGS_JS = ROOT / "templates/ui/findings-module.js"


def _run_node(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        raise AssertionError("Node.js is required for UI unit tests")
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, check=True)
    return json.loads(result.stdout)


def test_result_cta_preserves_scan_id_and_keeps_secondary_actions():
    result = _run_node(
        f"""
        const fs = require('fs'), vm = require('vm');
        class Element {{
          constructor(tag) {{ this.tagName = tag; this.children = []; this.events = {{}}; this.attributes = {{}}; this.hidden = false; this.value = ''; }}
          append(...items) {{ this.children.push(...items); }}
          prepend(item) {{ this.children.unshift(item); }}
          appendChild(item) {{ this.append(item); return item; }}
          replaceChildren(...items) {{ this.children = items; }}
          addEventListener(name, fn) {{ this.events[name] = fn; }}
          setAttribute(name, value) {{ this.attributes[name] = String(value); }}
          set textContent(value) {{ this._text = String(value); this.children = []; }}
          get textContent() {{ return this._text || this.children.map(x => x.textContent).join(''); }}
          set className(value) {{ this._className = value; }}
          get className() {{ return this._className || ''; }}
        }}
        global.document = {{ createElement: tag => new Element(tag) }};
        globalThis.confirm = () => true;
        vm.runInThisContext(fs.readFileSync('templates/ui/summary-reader.js', 'utf8'));
        vm.runInThisContext(fs.readFileSync('templates/ui/history-labels.js', 'utf8'));
        vm.runInThisContext(fs.readFileSync('{SUMMARY_JS}', 'utf8'));
        const scans = [
          {{ id: 'scan-42', target: 'https://safe.example', findings_count: 0, status: 'done', report_available: true }},
          {{ id: 'scan-error', target: 'https://error.example', findings_count: null, status: 'error', report_available: false }},
          {{ id: '<img src=x onerror=alert(1)>', target: 'https://hostile.example', findings_count: 2, status: 'done', report_available: false }}
        ];
        const api = {{
          get: async path => path === '/api/v1/scans'
            ? {{ ok: true, data: {{ scans, storage: {{}} }} }}
            : {{ ok: true, data: {{ new: [], fixed: [], persistent: [] }} }},
          post: async () => ({{ ok: true, data: {{}} }}),
          delete: async () => ({{ ok: true, data: {{}} }})
        }};
        const surface = new Element('div'), title = new Element('h1'), context = new Element('span');
        const modules = VulixSummaryModules.createSummaryModules({{ api, surfaceEl: surface, titleEl: title, contextEl: context, clearMessage() {{}}, hideOthers() {{}} }});
        (async () => {{
          await modules[0].mount();
          const anchors = [];
          const walk = node => {{ if (node.tagName === 'a') anchors.push(node); for (const child of node.children) walk(child); }};
          walk(surface);
          console.log(JSON.stringify({{
            primary: anchors.filter(a => a.textContent === '結果を見る').map(a => [a.href, a.className, a.attributes['aria-label']]),
            secondary: anchors.filter(a => ['ZIP', 'レポート'].includes(a.textContent)).map(a => a.textContent),
            diffCount: (() => {{ const all = []; const collect = n => {{ all.push(n); for (const c of n.children) collect(c); }}; collect(surface); return all.filter(n => n.tagName === 'button' && n.textContent === '差分').length; }} )(),
            safeText: surface.textContent.includes('<img src=x onerror=alert(1)>'),
            encodedHostileId: anchors.some(a => String(a.href).includes('%3Cimg'))
          }}));
        }})().catch(err => {{ console.error(err); process.exitCode = 1; }});
        """
    )
    assert result["primary"][0][0] == "#/findings?scan=scan-42"
    assert "primary" in result["primary"][0][1]
    assert "Scan scan-42" in result["primary"][0][2]
    assert result["secondary"].count("レポート") == 1
    assert result["secondary"].count("ZIP") == 3
    assert result["diffCount"] == 3
    assert result["safeText"] is True
    assert result["encodedHostileId"] is True


def test_findings_state_distinguishes_loading_empty_and_unavailable():
    result = _run_node(
        f"""
        const fs = require('fs');
        eval(fs.readFileSync('{FINDINGS_JS}', 'utf8'));
        const F = global.VulixFindingsModule;
        console.log(JSON.stringify([
          F.deriveFindingsState({{ loading: true }}),
          F.deriveFindingsState({{ findings: [], status: 'done' }}),
          F.deriveFindingsState({{ findings: [], status: 'scanning' }}),
          F.deriveFindingsState({{ unavailable: true }})
        ]));
        """
    )
    assert [item["state"] for item in result] == ["loading", "empty", "empty", "unavailable"]
    assert "0 件" in result[1]["reason"]
    assert "完了していない" in result[2]["reason"]
    assert "取得できない" in result[3]["reason"]


def test_navigation_contract_keeps_findings_deep_link_and_avoids_dynamic_markup():
    app_entry = (ROOT / "templates/ui/app-entry.js").read_text(encoding="utf-8")
    summary = SUMMARY_JS.read_text(encoding="utf-8")
    assert "#/findings?scan=" in summary
    assert "getActiveScanId" in app_entry
    assert "global.location.hash = `/${targetRoute}?scan=" in app_entry
    assert "innerHTML" not in summary
