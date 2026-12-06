"""Synthetic contracts for sidebar grouping, context breadcrumbs, and keyboard navigation."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]
APP_HTML = ROOT / "templates/app.html"
APP_ENTRY = ROOT / "templates/ui/app-entry.js"
NAVIGATION_MODEL = ROOT / "templates/ui/navigation-model.js"


def _node_json(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        raise AssertionError("Node.js is required for UI unit tests")
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, cwd=ROOT, check=True)
    return json.loads(result.stdout)


def test_sidebar_groups_have_collapsible_accessible_controls_and_warning_summary():
    content = APP_HTML.read_text(encoding="utf-8")
    assert content.count('class="nav-group"') == 4
    for group in ("overview", "scan", "investigation", "operations"):
        assert f'data-nav-group="{group}"' in content
        assert f'aria-controls="nav-items-{group}"' in content
        assert f'id="nav-items-{group}"' in content
        assert f'aria-labelledby="nav-group-{group}"' in content
    assert 'data-nav-warning-badge="investigation"' in content
    assert 'aria-label="現在位置"' in content
    assert 'id="breadcrumbGroup"' in content
    assert 'id="breadcrumbView"' in content
    assert 'id="breadcrumbScan"' in content


def test_navigation_model_preserves_safe_context_and_keyboard_contracts():
    result = _node_json(
        f"""
        const nav = require({str(NAVIGATION_MODEL)!r});
        console.log(JSON.stringify({{
          groups: Object.keys(nav.ROUTE_GROUP_MAP),
          context: nav.breadcrumb('findings', 'scan_20261207-01'),
          hostile: nav.breadcrumb('findings', '<img src=x onerror=alert(1)>'),
          collapsed: nav.expandedState(false, false),
          warningExpanded: nav.expandedState(false, true),
          down: nav.nextNavIndex(2, 4, 'ArrowDown'),
          up: nav.nextNavIndex(0, 4, 'ArrowUp'),
          enter: nav.nextNavIndex(1, 4, 'Enter')
        }}));
        """
    )
    assert result["groups"] == [
        "portal", "history", "setup", "monitor", "findings", "crawl",
        "traffic", "audit", "agent-skills", "settings",
    ]
    assert result["context"] == {"group": "結果・調査", "view": "Findings", "scanId": "scan_20261207-01"}
    assert result["hostile"]["scanId"] == ""
    assert result["collapsed"] is False
    assert result["warningExpanded"] is True
    assert result["down"] == 3
    assert result["up"] == 3
    assert result["enter"] == 1


def test_context_updates_use_dom_text_and_hash_routes_keep_scan_id():
    source = APP_ENTRY.read_text(encoding="utf-8")
    assert "updateBreadcrumb" in source
    assert "breadcrumbScan.textContent" in source
    assert "global.location.hash = `/${targetRoute}?scan=" in source
    assert "encodeURIComponent(activeScanId)" in source
    assert "addEventListener('keydown'" in source
    assert "event.key === 'Enter'" not in source  # native buttons handle Enter without custom activation
    assert "event.key === ' '" not in source
    assert "event.key === 'Escape'" in source
    assert "event.key === 'ArrowDown'" in source
    assert "event.key === 'ArrowUp'" in source
    assert "aria-current\", \"page\"" in source or "aria-current', 'page'" in source
