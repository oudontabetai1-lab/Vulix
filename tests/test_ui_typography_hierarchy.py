"""Synthetic contract tests for typography, hierarchy, and dense UI surfaces."""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
COMPONENTS_CSS = ROOT / "templates" / "ui" / "components.css"
APP_HTML = ROOT / "templates" / "app.html"
FINDINGS_JS = ROOT / "templates" / "ui" / "findings-module.js"
SETUP_JS = ROOT / "templates" / "ui" / "setup-module.js"
APP_ENTRY_JS = ROOT / "templates" / "ui" / "app-entry.js"
MONITOR_JS = ROOT / "templates" / "ui" / "monitor-module.js"


def test_typography_tokens_and_overflow_contracts_are_defined():
    css = COMPONENTS_CSS.read_text(encoding="utf-8")
    for token in (
        "--font-body",
        "--font-meta",
        "--font-badge",
        "--font-code",
        "--lh-body",
        "--lh-tight",
        "--lh-code",
    ):
        assert token in css
    assert ".ui-text-wrap" in css
    assert ".ui-code-wrap" in css
    assert ".ui-truncate" in css
    assert "overflow-wrap: anywhere" in css
    assert "word-break: break-word" in css
    assert "min-width: 0" in css

    # Primary controls and data labels use semantic tokens rather than
    # repeated microcopy sizes.
    for selector in (".history-btn", ".ui-input", ".ui-label", ".ui-badge", ".ui-code"):
        block = re.search(
            rf"{re.escape(selector)}\s*\{{(?P<body>.*?)\}}",
            css,
            flags=re.DOTALL,
        )
        assert block, selector
        assert "var(--font-" in block.group("body")


def test_findings_hierarchy_is_structured_and_text_is_dom_safe():
    js = FINDINGS_JS.read_text(encoding="utf-8")
    css = COMPONENTS_CSS.read_text(encoding="utf-8")
    for cls in (
        "findings-badge-group-primary",
        "findings-badge-group-secondary",
        "findings-badge-group-muted",
        "findings-actions-secondary",
    ):
        assert cls in js
    assert "primaryGroup.dataset.hierarchy = 'primary'" in js
    assert "secondaryGroup.dataset.hierarchy = 'secondary'" in js
    assert "mutedGroup.dataset.hierarchy = 'muted'" in js
    assert "actionsRow.dataset.hierarchy = 'actions'" in js
    assert ".findings-badge-group" in css
    assert ".findings-actions-row" in css

    # Dynamic findings values must be inserted as text nodes or escaped by the
    # evidence registry; no direct innerHTML assignment remains in this module.
    assert "innerHTML =" not in js
    for value in ("bSev.textContent", "bVerify.textContent", "bReview.textContent", "bProv.textContent"):
        assert value in js


def test_setup_has_one_visible_preflight_action_and_preserves_contract_ids():
    js = SETUP_JS.read_text(encoding="utf-8")
    for element_id in (
        "setupStartScanBtn",
        "setupPreflightBtn",
        "setupPrelaunchRerunBtn",
        "setupRunPreflightBtn",
        "setupReadinessSection",
    ):
        assert f"'{element_id}'" in js or f'"{element_id}"' in js
    assert "setup-primary-action" in js
    assert "setup-preflight-alias" in js
    assert "preflightBtn.hidden = true" in js
    assert "prelaunchRerunBtn.hidden = true" in js
    assert "setup-readiness-primary" in js
    assert "スキャン開始前の準備チェックを実行" in js


def test_monitor_state_and_auxiliary_toolbar_are_separated():
    app_entry = APP_ENTRY_JS.read_text(encoding="utf-8")
    monitor = MONITOR_JS.read_text(encoding="utf-8")
    app = APP_HTML.read_text(encoding="utf-8")
    assert "scan-status-primary" in app_entry
    assert "scan-status-secondary" in app_entry
    assert "monitor-toolbar-secondary" in monitor
    assert ".header .monitor-toolbar-secondary" in monitor
    assert "status" in app
    assert "scanContext" in app


def test_existing_shell_contracts_remain_present():
    app = APP_HTML.read_text(encoding="utf-8")
    setup = SETUP_JS.read_text(encoding="utf-8")
    assert app.count('data-route="') >= 5
    assert 'vulix-logo-mark.png' in app
    assert 'tokens.css' in app and 'components.css' in app
    assert ':focus-visible' in app
    assert "TAB_DEFINITIONS" in setup
    assert "role', 'tablist'" in setup
    assert "aria-controls" in setup
