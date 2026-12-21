"""Deterministic contract tests for the non-check context help registry."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def node(expr: str):
    result = subprocess.run(["node", "-e", expr], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def test_registry_metadata_and_validation():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify({version:h.HELP_METADATA_VERSION, errors:h.validateHelpRegistry()}));
    """)
    assert result == {"version": "1.0", "errors": []}


def test_all_screen_groups_and_semantic_distinctions():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const entries = Object.values(h.HELP_METADATA);
      console.log(JSON.stringify({
        screens: [...new Set(entries.map(x => x.screen))].sort(),
        configured: h.resolveContextHelp('setup.auth_configured_vs_authenticated').short_description,
        hypothesis: h.resolveContextHelp('findings.hypothesis_vs_confirmed').short_description
      }));
    """)
    assert result["screens"] == ["crawl_traffic", "findings", "monitor", "portal", "setup", "shell", "skills_settings"]
    assert "Configured" in result["configured"] or "設定" in result["configured"]
    assert "hypoth" in result["hypothesis"].lower() or "仮説" in result["hypothesis"]


def test_unknown_help_has_localized_safe_fallback():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify([h.resolveContextHelp('missing', {locale:'ja'}), h.resolveContextHelp('missing', {locale:'en'})]));
    """)
    assert result[0]["label"] == "説明準備中"
    assert result[1]["label"] == "Help details are being prepared"
    assert result[0]["isFallback"] is True


def test_runtime_states_are_explicit_and_never_ready_by_default():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const states = ['available','unavailable','unsupported','not_implemented','prerequisite_missing'];
      console.log(JSON.stringify(states.map(state => h.resolveContextHelp('setup.preflight_readiness', {
        capabilityStatus: state, unavailableReason: 'reason'
      }).runtime)));
    """)
    assert [item["capabilityStatus"] for item in result] == ["available", "unavailable", "unsupported", "not_implemented", "prerequisite_missing"]
    assert all(item["unavailableReason"] == "reason" for item in result[1:])


def test_runtime_secret_keys_are_redacted():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify(h.resolveContextHelp('settings.secret_scope_and_audit', {
        effectiveValue: {authorization:'Bearer secret', token:'abc', password:'pw', cookie:'sid', secret:'s', api_key:'k', mode:'normal'},
        runtimeState: {safe:'shown'}
      }).runtime));
    """)
    for key in ("authorization", "token", "password", "cookie", "secret", "api_key"):
        assert result["effectiveValue"][key] == "[redacted]"
    assert result["effectiveValue"]["mode"] == "normal"


def test_docs_url_rejects_javascript_and_data_schemes():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const bad = JSON.parse(JSON.stringify(h.HELP_METADATA));
      bad['shell.active_scan_context'].locales.ja.docs_url = 'javascript:alert(1)';
      const data = JSON.parse(JSON.stringify(h.HELP_METADATA));
      data['shell.active_scan_context'].locales.en.docs_url = 'data:text/html,x';
      console.log(JSON.stringify([h.validateHelpRegistry(bad), h.validateHelpRegistry(data)]));
    """)
    assert any("unsafe_docs_url" in error for error in result[0])
    assert any("unsafe_docs_url" in error for error in result[1])


def test_duplicate_broken_related_and_scanner_overlap_are_reported():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const entries = Object.values(h.HELP_METADATA).slice(0, 2).map(x => JSON.parse(JSON.stringify(x)));
      entries[0].locales.ja.related_help_ids = ['not.present'];
      entries.push(entries[0]);
      console.log(JSON.stringify(h.validateHelpRegistry(entries, {scannerCheckIds:['portal.scan_id']})));
    """)
    assert any("duplicate_help_id" in error for error in result)
    assert any("broken_related_help_id" in error for error in result)
    assert any("scanner_overlap" in error for error in result)


def test_trigger_is_button_and_blocks_parent_side_effects():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const doc = { createElement(tag) { return {
        tagName:tag, attrs:{}, listeners:{}, textContent:'',
        setAttribute(k,v){this.attrs[k]=String(v)}, addEventListener(k,v){this.listeners[k]=v}
      }; }};
      const button = h.createContextHelpTrigger(doc, 'shell.active_scan_context', {});
      const event = {preventDefault(){this.prevented=true}, stopPropagation(){this.stopped=true}};
      button.listeners.click(event);
      console.log(JSON.stringify({type:button.type, prevented:event.prevented, stopped:event.stopped}));
    """)
    assert result == {"type": "button", "prevented": True, "stopped": True}


def test_source_uses_dom_text_and_no_dynamic_html():
    source = (ROOT / "templates/ui/context-help.js").read_text()
    assert "innerHTML" not in source
    assert "outerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert "textContent" in source


def test_scan_state_vs_ws_state_migrated_details_in_ja_and_en():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify({
        ja: h.resolveContextHelp('monitor.scan_state_vs_ws_state', {locale: 'ja'}),
        en: h.resolveContextHelp('monitor.scan_state_vs_ws_state', {locale: 'en'}),
      }));
    """)
    ja_all = " ".join(str(result["ja"][k]) for k in ("purpose", "effect_or_scope", "risk_and_caveats", "status_meanings"))
    for token in ("running", "done", "aborted", "error", "connected", "reconnecting", "disconnected", "再ログインが必要", "unknown", "継続", "再接続"):
        assert token in ja_all, f"Missing '{token}' in ja monitor.scan_state_vs_ws_state"
    en_all = " ".join(str(result["en"][k]) for k in ("purpose", "effect_or_scope", "risk_and_caveats", "status_meanings"))
    for token in ("running", "done", "aborted", "error", "connected", "reconnecting", "disconnected", "login required", "unknown", "continues", "reconnects"):
        assert token in en_all, f"Missing '{token}' in en monitor.scan_state_vs_ws_state"


def test_app_loads_context_help_after_check_help():
    source = (ROOT / "templates/app.html").read_text()
    assert source.index('/ui/check-help.js') < source.index('/ui/context-help.js') < source.index('/ui/app-entry.js')
    assert 'data-context-help="shell.navigation_groups"' in source
    assert 'data-context-help="shell.workspace_views_and_assistance"' in source
    assert 'data-context-help="shell.advisor_readonly"' in source


def test_p2_workspace_and_setup_context_help_wiring():
    setup_src = (ROOT / "templates/ui/setup-module.js").read_text()
    assert "'toggles.exploration_only_profile': 'setup.exploration_only_profile'" in setup_src
    assert "'toggles.passive_observation': 'setup.passive_observation'" in setup_src
    result = node(r"""
      const h = require('./templates/ui/context-help.js');
      const ids = [
        'setup.exploration_only_profile',
        'setup.passive_observation',
        'shell.workspace_views_and_assistance',
        'shell.advisor_readonly',
      ];
      console.log(JSON.stringify(ids.map(id => {
        const item = h.resolveContextHelp(id, { locale: 'ja' });
        return { id: item.help_id, priority: item.priority, isFallback: item.isFallback, hasDesc: Boolean(item.short_description) };
      })));
    """)
    assert result == [
        {"id": "setup.exploration_only_profile", "priority": "P2", "isFallback": False, "hasDesc": True},
        {"id": "setup.passive_observation", "priority": "P2", "isFallback": False, "hasDesc": True},
        {"id": "shell.workspace_views_and_assistance", "priority": "P2", "isFallback": False, "hasDesc": True},
        {"id": "shell.advisor_readonly", "priority": "P2", "isFallback": False, "hasDesc": True},
    ]


def test_disabled_adjacent_trigger_is_not_disabled():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const doc = { createElement(tag) { return {tagName:tag, attrs:{}, listeners:{}, setAttribute(k,v){this.attrs[k]=String(v)}, addEventListener(k,v){this.listeners[k]=v}}; }};
      const button = h.createContextHelpTrigger(doc, 'setup.preflight_readiness', {});
      console.log(JSON.stringify({disabled:!!button.disabled, focusable:button.type === 'button'}));
    """)
    assert result == {"disabled": False, "focusable": True}


def test_required_metadata_fields_exist_for_every_entry():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify(Object.values(h.HELP_METADATA).every(entry =>
        entry.help_id && entry.screen && entry.target_key && entry.priority && entry.placement_reason &&
        entry.locales.ja && entry.locales.en && Array.isArray(entry.locales.ja.related_help_ids)
      )));
    """)
    assert result is True


def test_runtime_reason_is_text_safe_value():
    result = node("""
      const h = require('./templates/ui/context-help.js');
      const value = h.resolveContextHelp('traffic.empty_vs_failed_capture', {
        unavailableReason:'<script>alert(1)</script><img src=x onerror=alert(2)>'
      });
      console.log(JSON.stringify(value.runtime.unavailableReason));
    """)
    assert "<script>" in result
    assert "onerror" in result


def test_view_title_help_is_adjacent_and_idempotent():
    result = node(r"""
      const h = require('./templates/ui/context-help.js');
      class Node {
        constructor(tag, doc) { this.tagName = tag; this.ownerDocument = doc; this.children = []; this.parentNode = null; this.parentElement = null; this.attrs = {}; this.listeners = {}; this.textContent = ''; this.className = ''; this.nextSibling = null; }
        setAttribute(k, v) { this.attrs[k] = String(v); }
        getAttribute(k) { return this.attrs[k] || null; }
        addEventListener(k, v) { this.listeners[k] = v; }
        appendChild(child) { return this.insertBefore(child, null); }
        insertBefore(child, before) {
          const index = before == null ? this.children.length : this.children.indexOf(before);
          if (index < 0) throw new Error('missing sibling');
          this.children.splice(index, 0, child); child.parentNode = this; child.parentElement = this;
          this.children.forEach((item, i) => { item.nextSibling = this.children[i + 1] || null; });
          return child;
        }
        querySelector(selector) {
          return this.querySelectorAll(selector)[0] || null;
        }
        querySelectorAll(selector) {
          const all = [];
          const visit = (item) => { item.children.forEach(child => { if (selector === '[data-context-help]' && child.attrs['data-context-help']) all.push(child); if (selector === '.context-help-trigger' && child.className === 'context-help-trigger') all.push(child); visit(child); }); };
          visit(this);
          return all;
        }
        matches(selector) { return selector === '[data-context-help]' && !!this.attrs['data-context-help']; }
      }
      const doc = { createElement(tag) { return new Node(tag, doc); }, addEventListener(){}, removeEventListener(){}, body: null };
      const parent = new Node('header', doc);
      const title = new Node('strong', doc); title.setAttribute('data-context-help', 'shell.active_scan_context'); title.textContent = 'ポータル';
      parent.appendChild(title);
      h.attachContextHelp(title, 'shell.active_scan_context', {locale:'ja'});
      h.attachContextHelp(title, 'shell.active_scan_context', {locale:'ja'});
      console.log(JSON.stringify({text:title.textContent, childCount:parent.children.length, triggerAfter:parent.children[1].className}));
    """)
    assert result == {"text": "ポータル", "childCount": 2, "triggerAfter": "context-help-trigger"}


def test_redact_handles_cycles_and_prototype_keys():
    result = node(r"""
      const h = require('./templates/ui/context-help.js');
      const value = JSON.parse('{"safe":"ok","__proto__":{"polluted":true},"constructor":{"bad":true},"prototype":{"bad":true}}');
      value.self = value;
      value.items = []; value.items.push(value.items);
      const clean = h.redact(value);
      console.log(JSON.stringify({safe:clean.safe, self:clean.self, item:clean.items[0], polluted:typeof Object.prototype.polluted, ownProto:Object.prototype.hasOwnProperty.call(clean, '__proto__'), constructor:Object.prototype.hasOwnProperty.call(clean, 'constructor')}));
    """)
    assert result == {"safe": "ok", "self": "[Circular]", "item": "[Circular]", "polluted": "undefined", "ownProto": False, "constructor": False}


def test_context_help_focus_restoration_depends_on_close_reason():
    result = node(r"""
      const h = require('./templates/ui/context-help.js');
      class Node {
        constructor(tag, doc) { this.tagName = tag; this.ownerDocument = doc; this.children = []; this.parentNode = null; this.parentElement = null; this.attrs = {}; this.listeners = {}; this.className = ''; this.nextSibling = null; this.focusCount = 0; this.focus = () => { this.focusCount += 1; }; }
        setAttribute(k, v) { this.attrs[k] = String(v); }
        getAttribute(k) { return this.attrs[k] || null; }
        addEventListener(k, v) { this.listeners[k] = v; }
        append(...items) { items.forEach(item => this.appendChild(item)); }
        appendChild(child) { child.parentNode = this; child.parentElement = this; this.children.push(child); this.children.forEach((item, i) => item.nextSibling = this.children[i + 1] || null); return child; }
        insertBefore(child, before) { const i = before == null ? this.children.length : this.children.indexOf(before); this.children.splice(i, 0, child); child.parentNode = this; child.parentElement = this; this.children.forEach((item, j) => item.nextSibling = this.children[j + 1] || null); return child; }
        remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(item => item !== this); }
        contains(node) { return this === node || this.children.some(child => child.contains(node)); }
        querySelectorAll() { return []; }
        querySelector() { return null; }
        matches() { return false; }
      }
      const listeners = {};
      const doc = { createElement(tag) { return new Node(tag, doc); }, addEventListener(k, v) { listeners[k] = v; }, removeEventListener(k) { delete listeners[k]; }, body: null };
      const parent = new Node('div', doc);
      const host = new Node('span', doc); host.setAttribute('data-context-help', 'shell.active_scan_context'); parent.appendChild(host);
      const trigger = h.attachContextHelp(host, 'shell.active_scan_context')[0];
      trigger._openContextHelp(true);
      const outside = new Node('button', doc); parent.appendChild(outside);
      listeners.pointerdown({target: outside});
      const outsideCount = trigger.focusCount;
      trigger._openContextHelp(true); listeners.keydown({key:'Escape'}); const escapeCount = trigger.focusCount;
      trigger._openContextHelp(true);
      const popover = parent.children[parent.children.length - 1]; const close = popover.children[popover.children.length - 1];
      close.listeners.click({preventDefault(){}, stopPropagation(){}}); const closeCount = trigger.focusCount;
      console.log(JSON.stringify({outside:outsideCount, escape:escapeCount, close:closeCount}));
    """)
    assert result["outside"] == 0
    assert result["escape"] == 1
    assert result["close"] == 2


def test_findings_detail_help_is_adjacent_and_idempotent():
    result = node(r"""
      const contextHelp = require('./templates/ui/context-help.js');
      global.VulixContextHelp = contextHelp;
      const findings = require('./templates/ui/findings-module.js');
      class Node {
        constructor(tag, doc, text) { this.tagName = tag; this.ownerDocument = doc; this.children = []; this.parentNode = null; this.parentElement = null; this.attrs = {}; this.listeners = {}; this.className = ''; this.nextSibling = null; this.textContent = text || ''; }
        setAttribute(k, v) { this.attrs[k] = String(v); }
        getAttribute(k) { return this.attrs[k] || null; }
        addEventListener(k, v) { this.listeners[k] = v; }
        appendChild(child) { return this.insertBefore(child, null); }
        insertBefore(child, before) { const i = before == null ? this.children.length : this.children.indexOf(before); this.children.splice(i, 0, child); child.parentNode = this; child.parentElement = this; this.children.forEach((item, j) => item.nextSibling = this.children[j + 1] || null); return child; }
        querySelectorAll(selector) { const all = []; const visit = item => item.children.forEach(child => { if (selector === '[data-context-help]' && child.attrs['data-context-help']) all.push(child); visit(child); }); visit(this); return all; }
        querySelector() { return null; }
        matches() { return false; }
      }
      const doc = { createElement(tag) { return new Node(tag, doc); }, addEventListener(){}, removeEventListener(){}, body: null };
      const detail = new Node('section', doc);
      [['h3','findings.severity_confidence_verification','SQLI on q'], ['div','findings.hypothesis_vs_confirmed','Agent'], ['div','findings.reverify_and_evidence','reproduced']].forEach(([tag, id, text]) => { const host = new Node(tag, doc, text); host.setAttribute('data-context-help', id); detail.appendChild(host); });
      findings.attachFindingsContextHelp(detail, {locale:'ja'});
      findings.attachFindingsContextHelp(detail, {locale:'ja'});
      console.log(JSON.stringify({texts:detail.children.filter(x => x.attrs['data-context-help']).map(x => x.textContent), triggers:detail.children.filter(x => x.className === 'context-help-trigger').length}));
    """)
    assert result == {"texts": ["SQLI on q", "Agent", "reproduced"], "triggers": 3}


def test_attach_context_help_keeps_trigger_and_popover_outside_label():
    result = node(r"""
      const h = require('./templates/ui/context-help.js');
      class Node {
        constructor(tag, doc) { this.tagName = tag; this.ownerDocument = doc; this.children = []; this.parentNode = null; this.parentElement = null; this.attrs = {}; this.listeners = {}; this.className = ''; this.nextSibling = null; this.previousSibling = null; }
        setAttribute(k, v) { this.attrs[k] = String(v); }
        getAttribute(k) { return this.attrs[k] || null; }
        addEventListener(k, v) { this.listeners[k] = v; }
        append(...items) { items.forEach(item => this.appendChild(item)); }
        appendChild(child) { return this.insertBefore(child, null); }
        insertBefore(child, before) {
          const i = before == null ? this.children.length : this.children.indexOf(before);
          this.children.splice(i, 0, child); child.parentNode = this; child.parentElement = this;
          this.children.forEach((item, j) => { item.previousSibling = this.children[j - 1] || null; item.nextSibling = this.children[j + 1] || null; });
          return child;
        }
        closest(sel) {
          if (sel !== 'label') return null;
          let cur = this;
          while (cur) { if (cur.tagName === 'label') return cur; cur = cur.parentElement; }
          return null;
        }
        remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter(item => item !== this); }
        contains(node) { return this === node || this.children.some(child => child.contains(node)); }
        querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
        querySelectorAll(sel) {
          const all = [];
          const visit = item => item.children.forEach(child => {
            if (sel === '[data-context-help]' && child.attrs['data-context-help']) all.push(child);
            if (sel.startsWith('[data-context-help-for="') && child.attrs['data-context-help-for'] === sel.slice(24, -2)) all.push(child);
            visit(child);
          });
          visit(this);
          return all;
        }
        matches(sel) { return sel === '[data-context-help]' && !!this.attrs['data-context-help']; }
      }
      const doc = { createElement(tag) { return new Node(tag, doc); }, addEventListener(){}, removeEventListener(){}, body: null };
      const row = new Node('div', doc);
      const label = new Node('label', doc);
      const span = new Node('span', doc); span.setAttribute('data-context-help', 'setup.passive_observation');
      label.appendChild(span);
      row.appendChild(label);
      const t1 = h.attachContextHelp(row, { locale: 'ja' });
      const t2 = h.attachContextHelp(row, { locale: 'ja' });
      t1[0]._openContextHelp(true);
      const popover = row.children.find(c => c.className === 'context-help-popover');
      console.log(JSON.stringify({
        triggerCount: row.children.filter(c => c.className === 'context-help-trigger').length,
        sameTrigger: t1[0] === t2[0],
        triggerInsideLabel: t1[0].closest('label') !== null,
        popoverInsideLabel: popover ? popover.closest('label') !== null : true,
        labelChildCount: label.children.length,
      }));
    """)
    assert result == {
        "triggerCount": 1,
        "sameTrigger": True,
        "triggerInsideLabel": False,
        "popoverInsideLabel": False,
        "labelChildCount": 1,
    }


def test_all_p1_help_ids_are_placed_in_ui_sources():
    """Every P1 ID in HELP_METADATA must be wired in at least one UI source with no exclusions."""
    p1_ids = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify(
        Object.values(h.HELP_METADATA)
          .filter(entry => entry.priority === 'P1')
          .map(entry => entry.help_id)
          .sort()
      ));
    """)
    ui_sources = [ROOT / "templates/app.html"] + sorted(
        p for p in (ROOT / "templates/ui").glob("*.js") if p.name != "context-help.js"
    )
    combined = "\n".join(p.read_text(encoding="utf-8") for p in ui_sources)

    missing = [help_id for help_id in p1_ids if help_id not in combined]
    assert missing == [], f"Unplaced P1 context-help IDs in UI sources: {missing}"


def test_ja_labels_are_not_ascii_only_and_no_duplicate_punctuation():
    """Static copy quality checks: no ASCII-only ja labels and no duplicated punctuation in ja/en."""
    import re

    metadata = node("""
      const h = require('./templates/ui/context-help.js');
      console.log(JSON.stringify(h.HELP_METADATA));
    """)
    copy_fields = (
        "label",
        "short_description",
        "purpose",
        "effect_or_scope",
        "prerequisites",
        "risk_and_caveats",
        "status_meanings",
    )
    dup_punct = re.compile(r"(\.。|。\.|。。|\.\.|、。|。、|、、)")

    ascii_only_ja_labels: list[str] = []
    ascii_only_ja_descriptions: list[str] = []
    punct_issues: list[str] = []

    for help_id, entry in sorted(metadata.items()):
        ja = entry["locales"]["ja"]
        if ja["label"].isascii():
            ascii_only_ja_labels.append(f"{help_id}: {ja['label']!r}")
        if ja["short_description"].isascii():
            ascii_only_ja_descriptions.append(f"{help_id}: {ja['short_description']!r}")
        for lang in ("ja", "en"):
            loc = entry["locales"][lang]
            for field in copy_fields:
                text = str(loc.get(field, ""))
                if dup_punct.search(text):
                    punct_issues.append(f"{help_id}.{lang}.{field}: {text!r}")

    assert ascii_only_ja_labels == [], f"ASCII-only ja labels found: {ascii_only_ja_labels}"
    assert ascii_only_ja_descriptions == [], f"ASCII-only ja short_description found: {ascii_only_ja_descriptions}"
    assert punct_issues == [], f"Duplicate punctuation found: {punct_issues}"


