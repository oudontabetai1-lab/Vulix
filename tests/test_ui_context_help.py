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


def test_app_loads_context_help_after_check_help():
    source = (ROOT / "templates/app.html").read_text()
    assert source.index('/ui/check-help.js') < source.index('/ui/context-help.js') < source.index('/ui/app-entry.js')
    assert 'data-context-help="shell.navigation_groups"' in source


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
