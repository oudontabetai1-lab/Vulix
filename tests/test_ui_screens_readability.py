"""Headless readability, keyboard, and 200% zoom tests for Portal, Crawl, Settings, Traffic, and /app."""
from __future__ import annotations

import json
from typing import Any

import pytest

from tests.ui_harness import UIHarness, require_browser, ui_harness

WIDTHS = [1440, 1280, 768, 640, 384]
LONG_BASE = "https://enterprise-security-portal.example.test/tenant-alpha/v2/application-workspace/module-overview"
LONG_CHECKS = [
    "reflected_cross_site_scripting_extended_dom_context",
    "sql_injection_time_based_blind_verification",
    "server_side_template_injection_sandbox_escape",
    "broken_object_level_authorization_idor_probe",
    "cross_site_request_forgery_token_replay",
]


def _seed_heavy_screens_data(harness: UIHarness) -> str:
    harness.seed_representative_scans()
    scan_id = "20261026_200000"
    d = harness.output_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.html").write_text("<html><body>Heavy Synthetic Report</body></html>", encoding="utf-8")
    (d / "scan_config.json").write_text(
        json.dumps({"config": {"url": LONG_BASE, "mode": "hybrid"}}),
        encoding="utf-8",
    )

    visited = []
    pages = []
    findings = []
    traffic_entries = []
    severities = ["critical", "high", "medium", "low", "info"]
    for i in range(18):
        u = (
            f"{LONG_BASE}/department-{i:02d}/nested/resource-collection/item-{i:03d}"
            "?tenant_scope=extended_audit_context&filter=active_entries"
        )
        visited.append(u)
        pages.append({
            "url": u,
            "depth": 1 if i < 6 else 2,
            "forms": 2,
            "form_details": [
                {
                    "action": f"{LONG_BASE}/department-{i:02d}/submit-form-endpoint",
                    "method": "post",
                    "fields": [
                        {"name": f"organization_member_profile_custom_parameter_{i}", "type": "text"},
                        {"name": "csrf_verification_nonce_token", "type": "hidden"},
                    ],
                }
            ],
        })
        if i < 10:
            findings.append({
                "id": f"finding_heavy_{i:03d}",
                "check_type": LONG_CHECKS[i % len(LONG_CHECKS)],
                "severity": severities[i % len(severities)],
                "url": u,
                "field_name": f"organization_member_profile_custom_parameter_{i}",
                "evidence": (
                    f"Synthetic reflected payload observed unescaped in HTTP response "
                    f"for parameter organization_member_profile_custom_parameter_{i}"
                ),
                "verified": i % 2 == 0,
                "verification_state": "reproduced" if i % 2 == 0 else "assumed",
                "source": "scanner" if i % 2 == 0 else "agent",
            })
        traffic_entries.append({
            "id": f"req_heavy_{i:03d}",
            "method": ["GET", "POST", "PUT", "DELETE"][i % 4],
            "url": u,
            "request_headers": {
                "Content-Type": "application/json; charset=utf-8",
                "X-Custom-Tenant-Correlation-Identifier": f"corr-tenant-alpha-heavy-synthetic-{i:03d}-abcdef0123456789",
                "User-Agent": "Vulix-Audit-Synthetic-Agent/1.0",
            },
            "response_headers": {
                "Content-Type": "application/json; charset=utf-8",
                "X-Frame-Options": "DENY",
            },
            "post_data": json.dumps({
                "organization_member_profile_custom_parameter": f"synthetic_value_{i}_" + "x" * 60,
                "nested_scope": "audit_verification",
            }) if i % 4 in (1, 2) else "",
            "status": [200, 201, 302, 403, 500][i % 5],
            "source": "scanner" if i % 2 == 0 else "browser",
            "ts": 1700000000.0 + i * 15,
        })

    (d / "evidence.json").write_text(
        json.dumps({
            "target": LONG_BASE,
            "scan_date": "2026-10-26T20:00:00",
            "status": "done",
            "mode": "hybrid",
            "coverage": {"pages_crawled": len(visited), "forms_tested": len(visited) * 2},
            "visited_urls": visited,
            "pages": pages,
            "findings": findings,
        }, indent=2),
        encoding="utf-8",
    )
    (d / "http_requests.jsonl").write_text(
        "\n".join(json.dumps(e) for e in traffic_entries),
        encoding="utf-8",
    )

    for k in range(1, 10):
        sid = f"20261026_19{k:02d}00"
        dk = harness.output_dir / sid
        dk.mkdir(parents=True, exist_ok=True)
        (dk / "report.html").write_text("<html><body>Report</body></html>", encoding="utf-8")
        (dk / "evidence.json").write_text(
            json.dumps({
                "target": f"{LONG_BASE}/project-service-{k:02d}/dashboard/overview",
                "scan_date": f"2026-10-26T19:{k:02d}:00",
                "status": "done" if k % 3 else "aborted",
                "coverage": {"pages_crawled": 5 + k, "forms_tested": k},
                "findings": [],
            }),
            encoding="utf-8",
        )
    return scan_id


def test_portal_readability_no_nested_scroll_and_keyboard(ui_harness: UIHarness):
    """Portal has no page overflow, no nested card scroll inside #summarySurface, readable fonts, and Tab reachability."""
    require_browser()
    _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            page.set_viewport_size({"width": 1440, "height": 900})
            page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
            page.evaluate(f"() => document.documentElement.lang = '{lang}'")
            page.wait_for_selector("#summarySurface table tbody tr")
            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                m = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const surf = document.getElementById('summarySurface');
                    const panes = [...surf.querySelectorAll('.findings-detail-pane')];
                    const nestedScrollPanes = panes.filter(p => {
                        const st = getComputedStyle(p);
                        return (st.overflowY === 'auto' || st.overflowY === 'scroll') && p.scrollHeight > p.clientHeight + 2;
                    }).length;
                    const smallFonts = [];
                    for (const el of surf.querySelectorAll('h2, th, td, p, button, a, input')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        const fs = parseFloat(getComputedStyle(el).fontSize);
                        if (fs < 11.2 - 0.05) smallFonts.push({ tag: el.tagName, fs });
                    }
                    const h2 = surf.querySelector('h2');
                    const bodyFs = parseFloat(getComputedStyle(document.body).fontSize);
                    const h2Fs = h2 ? parseFloat(getComputedStyle(h2).fontSize) : 0;
                    const h2Fw = h2 ? parseInt(getComputedStyle(h2).fontWeight, 10) : 0;
                    return {
                        docOverflow: document.documentElement.scrollWidth > vw + 1,
                        nestedScrollPanes,
                        smallFonts,
                        h2Fs,
                        h2Fw,
                        bodyFs,
                    };
                }""")
                assert not m["docOverflow"], f"{lang}/{width}: Portal horizontal overflow"
                assert m["nestedScrollPanes"] == 0, f"{lang}/{width}: Portal cards must not create nested scroll inside #summarySurface"
                assert not m["smallFonts"], f"{lang}/{width}: Portal elements below 0.7rem: {m['smallFonts']}"
                assert m["h2Fs"] > m["bodyFs"] and m["h2Fw"] >= 600, f"{lang}/{width}: Portal heading hierarchy inverted"

        # Keyboard: Tab reaches primary controls in Portal
        page.set_viewport_size({"width": 1280, "height": 800})
        first_btn = page.locator("#summarySurface button").first
        first_btn.focus()
        assert first_btn.evaluate("el => el === document.activeElement")
        reached_schedule_input = False
        for _ in range(95):
            page.keyboard.press("Tab")
            if page.evaluate("() => document.activeElement?.getAttribute('aria-label') === '定期スキャン対象URL'"):
                reached_schedule_input = True
                break
        assert reached_schedule_input, "Could not reach schedule URL input via sequential Tab"
    finally:
        page.close()


def test_crawl_toolbar_explorer_drawer_readability_and_fonts(ui_harness: UIHarness):
    """Crawl toolbar select, Explorer narrow layout, detail drawer actions, and badges stay readable without overflow."""
    require_browser()
    scan_id = _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            page.set_viewport_size({"width": 1440, "height": 900})
            page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
            page.evaluate(f"() => document.documentElement.lang = '{lang}'")
            page.wait_for_selector("#crawlSurface", state="visible")
            page.wait_for_selector("button[data-mode='explorer']", state="visible")

            # 1. Explorer mode with selected node across all widths
            page.locator("button[data-mode='explorer']").click()
            page.wait_for_selector(".crawl-tree-row")
            page.locator(".crawl-tree-row").first.click()
            page.wait_for_selector(".crawl-explorer-detail", state="visible")

            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                m = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const surf = document.getElementById('crawlSurface');
                    const sel = surf.querySelector('.crawl-select');
                    const selRect = sel ? sel.getBoundingClientRect() : null;
                    const detail = surf.querySelector('.crawl-explorer-detail');
                    const detailRect = detail ? detail.getBoundingClientRect() : null;
                    const outOfVw = [];
                    for (const el of surf.querySelectorAll('select, button, a')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0 || getComputedStyle(el).visibility === 'hidden') continue;
                        if (r.right > vw + 2) {
                            outOfVw.push({ tag: el.tagName, cls: el.className, right: Math.round(r.right), vw });
                        }
                    }
                    const smallFonts = [];
                    for (const el of surf.querySelectorAll('.crawl-tree-vuln, .crawl-kind-badge, .crawl-method-badge, .crawl-sev-badge, .crawl-verified-pill, .action-disabled-tag')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        const fs = parseFloat(getComputedStyle(el).fontSize);
                        if (fs < 11.2 - 0.05) smallFonts.push({ cls: el.className, fs: Number(fs.toFixed(2)) });
                    }
                    return {
                        docOverflow: document.documentElement.scrollWidth > vw + 1,
                        selRight: selRect ? Math.round(selRect.right) : 0,
                        detailW: detailRect ? Math.round(detailRect.width) : 0,
                        outOfVw,
                        smallFonts,
                    };
                }""")
                assert not m["docOverflow"], f"{lang}/{width}: Crawl Explorer horizontal overflow"
                assert m["selRight"] <= width + 2, f"{lang}/{width}: .crawl-select overflows viewport ({m['selRight']} > {width})"
                assert not m["outOfVw"], f"{lang}/{width}: Crawl Explorer controls overflow viewport: {m['outOfVw']}"
                assert m["detailW"] >= min(260, width - 40), f"{lang}/{width}: Explorer detail pane crushed ({m['detailW']}px)"
                assert not m["smallFonts"], f"{lang}/{width}: Crawl badges below 0.7rem: {m['smallFonts']}"

            # 2. List mode with detail drawer open (form node with long action URL)
            page.set_viewport_size({"width": 1440, "height": 900})
            page.locator("button[data-mode='list']").click()
            page.wait_for_selector(".crawl-list-surface table tbody tr")
            # Click a row that has actions (form row)
            form_rows = page.locator(".crawl-list-surface table tbody tr", has_text="フォーム")
            if form_rows.count() > 0:
                form_rows.first.click()
            else:
                page.locator(".crawl-list-surface table tbody tr").first.click()
            page.wait_for_selector(".crawl-detail-drawer", state="visible")

            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                dm = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const drawer = document.querySelector('.crawl-detail-drawer');
                    const clipped = [];
                    for (const sec of drawer.querySelectorAll('.crawl-detail-section')) {
                        if (sec.scrollWidth > sec.clientWidth + 2) {
                            clipped.push({ sw: Math.round(sec.scrollWidth), cw: Math.round(sec.clientWidth) });
                        }
                    }
                    const outOfVw = [];
                    for (const el of drawer.querySelectorAll('button, a')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        if (r.right > vw + 2) {
                            outOfVw.push({ tag: el.tagName, cls: el.className, right: Math.round(r.right), vw });
                        }
                    }
                    const smallFonts = [];
                    for (const el of drawer.querySelectorAll('.crawl-kind-badge, .crawl-method-badge, .crawl-sev-badge, .crawl-verified-pill, .action-disabled-tag')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        const fs = parseFloat(getComputedStyle(el).fontSize);
                        if (fs < 11.2 - 0.05) smallFonts.push({ cls: el.className, fs: Number(fs.toFixed(2)) });
                    }
                    return { clipped, outOfVw, smallFonts };
                }""")
                assert not dm["clipped"], f"{lang}/{width}: Crawl detail drawer section clipped: {dm['clipped']}"
                assert not dm["outOfVw"], f"{lang}/{width}: Crawl detail drawer controls out of viewport: {dm['outOfVw']}"
                assert not dm["smallFonts"], f"{lang}/{width}: Crawl drawer badges below 0.7rem: {dm['smallFonts']}"
    finally:
        page.close()


def test_crawl_keyboard_navigation_tree_list_and_escape(ui_harness: UIHarness):
    """Crawl Explorer tree and List rows support ArrowDown/ArrowUp/Enter/Space and Escape closes drawer."""
    require_browser()
    scan_id = _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector("#crawlSurface", state="visible")

        # Explorer tree ArrowDown + Enter
        page.locator("button[data-mode='explorer']").click()
        page.wait_for_selector(".crawl-tree-row")
        rows = page.locator(".crawl-tree-row")
        assert rows.count() >= 2
        rows.nth(0).focus()
        page.keyboard.press("ArrowDown")
        assert rows.nth(1).evaluate("el => el === document.activeElement"), "ArrowDown must move focus to next tree row"
        page.keyboard.press("Enter")
        assert "selected" in (rows.nth(1).get_attribute("class") or "")

        # List mode ArrowDown + Enter opens drawer, Escape closes it
        page.locator("button[data-mode='list']").click()
        page.wait_for_selector(".crawl-list-surface table tbody tr")
        trows = page.locator(".crawl-list-surface table tbody tr")
        assert trows.count() >= 2
        trows.nth(0).focus()
        page.keyboard.press("ArrowDown")
        assert trows.nth(1).evaluate("el => el === document.activeElement"), "ArrowDown must move focus to next list row"
        page.keyboard.press("Enter")
        assert page.locator(".crawl-detail-drawer").is_visible()
        page.keyboard.press("Escape")
        assert not page.locator(".crawl-detail-drawer").is_visible()
    finally:
        page.close()


def test_settings_readability_and_keyboard(ui_harness: UIHarness):
    """Settings has no overflow/clipping/small fonts across widths and all primary controls are Tab-reachable."""
    require_browser()
    _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            page.set_viewport_size({"width": 1440, "height": 900})
            page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
            page.evaluate(f"() => document.documentElement.lang = '{lang}'")
            page.wait_for_selector("#settingsSurface #saveSettingsBtn", state="visible")
            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                m = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const surf = document.getElementById('settingsSurface');
                    const smallFonts = [];
                    for (const el of surf.querySelectorAll('h3, label, input, select, button, th, td, p, span')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        let hasText = false;
                        for (const n of el.childNodes) {
                            if (n.nodeType === 3 && n.textContent.trim().length > 0) { hasText = true; break; }
                        }
                        if (!hasText) continue;
                        const fs = parseFloat(getComputedStyle(el).fontSize);
                        if (fs < 11.2 - 0.05) smallFonts.push({ tag: el.tagName, cls: el.className, fs });
                    }
                    const h3 = surf.querySelector('h3');
                    const bodyFs = parseFloat(getComputedStyle(document.body).fontSize);
                    return {
                        docOverflow: document.documentElement.scrollWidth > vw + 1,
                        smallFonts,
                        h3Fs: h3 ? parseFloat(getComputedStyle(h3).fontSize) : 0,
                        bodyFs,
                    };
                }""")
                assert not m["docOverflow"], f"{lang}/{width}: Settings horizontal overflow"
                assert not m["smallFonts"], f"{lang}/{width}: Settings text below 0.7rem: {m['smallFonts']}"
                assert m["h3Fs"] > m["bodyFs"], f"{lang}/{width}: Settings heading hierarchy inverted"

        # Keyboard Tab reachability across notification & retention controls
        page.set_viewport_size({"width": 1280, "height": 800})
        page.locator("#webhookUrlInput").focus()
        reached = set()
        for _ in range(30):
            page.keyboard.press("Tab")
            aid = page.evaluate("() => document.activeElement?.id || ''")
            if aid:
                reached.add(aid)
        assert "saveSettingsBtn" in reached and "testNotificationBtn" in reached
    finally:
        page.close()


def test_traffic_responsive_split_view_fonts_and_keyboard(ui_harness: UIHarness):
    """Traffic stacks cleanly at narrow widths without clipping/overlap, respects min font sizes, and supports Arrow/Enter."""
    require_browser()
    scan_id = _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            page.set_viewport_size({"width": 1440, "height": 900})
            page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
            page.evaluate(f"() => document.documentElement.lang = '{lang}'")
            page.wait_for_selector(".traffic-row")
            page.locator(".traffic-row").first.click()
            page.wait_for_selector(".traffic-detail-pane", state="visible")

            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                m = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const surf = document.getElementById('trafficSurface');
                    const split = surf.querySelector('.traffic-split-view');
                    const listPane = surf.querySelector('.traffic-list-pane');
                    const detailPane = surf.querySelector('.traffic-detail-pane');
                    const lr = listPane.getBoundingClientRect();
                    const dr = detailPane.getBoundingClientRect();
                    const panesOverlap = (
                        Math.min(lr.right, dr.right) - Math.max(lr.left, dr.left) > 2 &&
                        Math.min(lr.bottom, dr.bottom) - Math.max(lr.top, dr.top) > 2
                    );
                    const smallFonts = [];
                    for (const el of surf.querySelectorAll('.traffic-badge, .traffic-ip-chip')) {
                        const r = el.getBoundingClientRect();
                        if (r.width === 0 || r.height === 0) continue;
                        const fs = parseFloat(getComputedStyle(el).fontSize);
                        if (fs < 11.2 - 0.05) smallFonts.push({ cls: el.className, fs: Number(fs.toFixed(2)) });
                    }
                    return {
                        docOverflow: document.documentElement.scrollWidth > vw + 1,
                        splitOverflow: split.scrollWidth > split.clientWidth + 2,
                        detailRight: Math.round(dr.right),
                        listW: Math.round(lr.width),
                        panesOverlap,
                        smallFonts,
                    };
                }""")
                assert not m["docOverflow"], f"{lang}/{width}: Traffic horizontal overflow"
                assert not m["splitOverflow"], f"{lang}/{width}: .traffic-split-view horizontal overflow"
                assert m["detailRight"] <= width + 2, f"{lang}/{width}: .traffic-detail-pane overflows viewport ({m['detailRight']} > {width})"
                assert m["listW"] >= min(280, width - 40), f"{lang}/{width}: .traffic-list-pane crushed ({m['listW']}px)"
                assert not m["panesOverlap"], f"{lang}/{width}: Traffic list and detail panes overlap"
                assert not m["smallFonts"], f"{lang}/{width}: Traffic badges below 0.7rem: {m['smallFonts']}"

        # Verify narrow-width row click is not intercepted by detail pane
        page.set_viewport_size({"width": 384, "height": 800})
        page.locator(".traffic-row").nth(1).click()
        assert "active" in (page.locator(".traffic-row").nth(1).get_attribute("class") or "")

        # Keyboard: ArrowDown + Enter selects next row
        page.set_viewport_size({"width": 1280, "height": 800})
        rows = page.locator(".traffic-row")
        rows.nth(0).focus()
        page.keyboard.press("ArrowDown")
        assert rows.nth(1).evaluate("el => el === document.activeElement"), "ArrowDown must move focus to next traffic row"
        page.keyboard.press("Enter")
        assert "active" in (rows.nth(1).get_attribute("class") or "")
    finally:
        page.close()


def test_traffic_load_more_keyboard(ui_harness: UIHarness):
    """Traffic load-more row is keyboard reachable via ArrowDown and loads more rows via Enter and Space."""
    require_browser()
    scan_id = "20261026_200050"
    d = ui_harness.output_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.html").write_text("<html><body>Traffic Load More Report</body></html>", encoding="utf-8")
    (d / "evidence.json").write_text(
        json.dumps({
            "target": LONG_BASE,
            "scan_date": "2026-10-26T20:00:50",
            "status": "done",
            "mode": "normal",
            "coverage": {"pages_crawled": 1, "forms_tested": 0},
            "visited_urls": [LONG_BASE],
            "pages": [],
            "findings": [],
        }),
        encoding="utf-8",
    )
    entries = [
        {
            "id": f"req_chunk_{i:03d}",
            "method": "GET",
            "url": f"{LONG_BASE}/item/{i:03d}",
            "request_headers": {},
            "response_headers": {},
            "post_data": "",
            "status": 200,
            "source": "browser",
            "ts": 1700000000.0 + i,
        }
        for i in range(105)
    ]
    (d / "http_requests.jsonl").write_text(
        "\n".join(json.dumps(e) for e in entries),
        encoding="utf-8",
    )

    page = ui_harness.new_page(width=1280, height=800)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector(".traffic-row")

        rows = page.locator(".traffic-row")
        assert rows.count() == 50

        load_more_row = page.locator("tbody tr:has(.traffic-load-more-cell)")
        assert load_more_row.count() == 1
        assert load_more_row.get_attribute("tabindex") == "-1"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1
        assert load_more_row.get_attribute("role") == "button"
        assert (load_more_row.get_attribute("aria-label") or "").strip() != ""

        # End from first row moves focus to load-more row (last loaded row) with a single Tab stop
        rows.nth(0).focus()
        page.keyboard.press("End")
        assert load_more_row.evaluate("el => el === document.activeElement"), "End must focus load-more row when more entries exist"
        assert load_more_row.get_attribute("tabindex") == "0"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1

        # ArrowUp returns to last rendered traffic row, then ArrowDown returns to load-more row
        page.keyboard.press("ArrowUp")
        assert rows.nth(49).evaluate("el => el === document.activeElement")
        assert load_more_row.get_attribute("tabindex") == "-1"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1
        page.keyboard.press("ArrowDown")
        assert load_more_row.evaluate("el => el === document.activeElement"), "ArrowDown from last row must focus load-more row"
        assert load_more_row.get_attribute("tabindex") == "0"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1

        # Enter on load-more row loads next chunk and moves focus to first newly rendered row
        page.keyboard.press("Enter")
        assert rows.count() == 100
        assert rows.nth(50).evaluate("el => el === document.activeElement"), "Enter on load-more row must focus first newly rendered row"
        assert load_more_row.get_attribute("tabindex") == "-1"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1

        # ArrowDown from new last rendered row focuses load-more row again, Space loads remaining rows
        rows.nth(99).focus()
        page.keyboard.press("ArrowDown")
        assert load_more_row.evaluate("el => el === document.activeElement"), "ArrowDown from row 100 must focus load-more row"
        page.keyboard.press(" ")
        assert rows.count() == 105
        assert load_more_row.count() == 0
        assert rows.nth(100).evaluate("el => el === document.activeElement"), "Space on load-more row must focus first newly rendered row"
        assert page.locator('tbody tr[tabindex="0"]').count() == 1
    finally:
        page.close()


def test_monitor_hypothesis_counter_min_font_size(ui_harness: UIHarness):
    """Monitor header and badge hypothesis (>0 hyp) counters stay at or above 0.7rem (11.2px)."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1280, height=800)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        page.goto(f"{ui_harness.server_url}/app#/monitor", wait_until="domcontentloaded")
        page.wait_for_function(
            '() => Boolean(document.querySelector("#monitorModule")?.shadowRoot?.querySelector("#statFindings"))'
        )
        page.evaluate(
            """() => {
                const frame = document.getElementById('monitorFrame');
                const w = frame && frame.contentWindow;
                if (!w || typeof w.dispatchLegacyEvent !== 'function') {
                    throw new Error('dispatchLegacyEvent missing');
                }
                w.dispatchLegacyEvent({
                    type: 'finding',
                    timestamp: 1700000300,
                    data: {
                        id: 'finding_hyp_001',
                        check_type: 'xss',
                        severity: 'medium',
                        url: 'https://example.test/hyp',
                        field_name: 'q',
                        evidence: 'Agent hypothesis',
                        verified: false,
                        verification_state: 'assumed',
                        source: 'agent',
                    },
                });
            }"""
        )
        page.wait_for_function(
            """() => {
                const sr = document.getElementById('monitorModule')?.shadowRoot;
                const hypSpan = sr?.querySelector('#statFindings span');
                const hypBadge = sr?.querySelector('#hypothesisCount');
                return Boolean(hypSpan?.textContent?.includes('1 hyp') && hypBadge?.textContent?.includes('1 hyp'));
            }"""
        )
        res = page.evaluate(
            """() => {
                const sr = document.getElementById('monitorModule').shadowRoot;
                const hypSpan = sr.querySelector('#statFindings span');
                const hypBadge = sr.querySelector('#hypothesisCount');
                return {
                    spanText: hypSpan ? hypSpan.textContent : '',
                    spanFs: hypSpan ? parseFloat(getComputedStyle(hypSpan).fontSize) : 0,
                    badgeText: hypBadge ? hypBadge.textContent : '',
                    badgeFs: hypBadge ? parseFloat(getComputedStyle(hypBadge).fontSize) : 0,
                };
            }"""
        )
        assert "1 hyp" in res["spanText"], f"Expected '(1 hyp)' in #statFindings span, got {res}"
        assert "1 hyp" in res["badgeText"], f"Expected '1 hyp' in #hypothesisCount, got {res}"
        assert res["spanFs"] >= 11.2 - 0.05, f"#statFindings hyp span below 0.7rem: {res['spanFs']}px"
        assert res["badgeFs"] >= 11.2 - 0.05, f"#hypothesisCount badge below 0.7rem: {res['badgeFs']}px"
    finally:
        page.close()


def test_200_percent_zoom_across_nine_screens(ui_harness: UIHarness):
    """200% CSS zoom (640x400 viewport @ device_scale_factor=2, equivalent to 1280x800 at 200%) has no horizontal overflow or offscreen primary controls across 9 screens."""
    require_browser()
    scan_id = _seed_heavy_screens_data(ui_harness)
    # Create a 640x400 context with device_scale_factor=2 (exact 200% CSS zoom of 1280x800)
    page = ui_harness.new_page(width=1280, height=800)
    ctx = page.context.browser.new_context(viewport={"width": 640, "height": 400}, device_scale_factor=2)
    zpage = ctx.new_page()
    zpage.route_web_socket("**/ws", lambda ws: None)
    try:
        screens = [
            ("portal", f"{ui_harness.server_url}/app#/portal", "#summarySurface"),
            ("monitor", f"{ui_harness.server_url}/app#/monitor", "#monitorModule"),
            ("findings", f"{ui_harness.server_url}/app#/findings?scan={scan_id}", "#findingsSurface"),
            ("crawl", f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", "#crawlSurface"),
            ("setup", f"{ui_harness.server_url}/app#/setup", "#setupSurface"),
            ("agent-skills", f"{ui_harness.server_url}/app#/agent-skills", "#agentSkillsSurface"),
            ("settings", f"{ui_harness.server_url}/app#/settings", "#settingsSurface"),
            ("history", f"{ui_harness.server_url}/app#/history", "#summarySurface"),
            ("audit", f"{ui_harness.server_url}/app#/audit", "#summarySurface"),
        ]
        for name, url, surf_sel in screens:
            zpage.goto(url, wait_until="domcontentloaded")
            zpage.wait_for_selector(surf_sel, state="visible")
            zpage.wait_for_function(
                "(sel) => { const s = document.querySelector(sel); return Boolean(s && (s.children.length > 0 || (s.shadowRoot && s.shadowRoot.children.length > 0))); }",
                arg=surf_sel,
            )
            zpage.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            m = zpage.evaluate("""(sel) => {
                const vw = window.innerWidth;
                const surf = document.querySelector(sel);
                const offscreen = [];
                for (const el of surf.querySelectorAll('button, a, input, select')) {
                    const r = el.getBoundingClientRect();
                    if (r.width === 0 || r.height === 0 || getComputedStyle(el).visibility === 'hidden') continue;
                    // Ignore controls inside intentionally horizontally-scrollable tab strips / tables
                    let cur = el.parentElement;
                    let insideScrollX = false;
                    while (cur && cur !== surf) {
                        const ox = getComputedStyle(cur).overflowX;
                        if ((ox === 'auto' || ox === 'scroll') && cur.scrollWidth > cur.clientWidth + 2) {
                            insideScrollX = true;
                            break;
                        }
                        cur = cur.parentElement;
                    }
                    if (!insideScrollX && r.right > vw + 2) {
                        offscreen.push({ tag: el.tagName, id: el.id || '', cls: el.className, right: Math.round(r.right), vw });
                    }
                }
                return {
                    docOverflow: document.documentElement.scrollWidth > vw + 1,
                    docSW: document.documentElement.scrollWidth,
                    vw,
                    offscreen,
                };
            }""", surf_sel)
            assert not m["docOverflow"], f"200% zoom {name}: page horizontal overflow ({m['docSW']} > {m['vw']})"
            assert not m["offscreen"], f"200% zoom {name}: primary controls offscreen: {m['offscreen']}"
    finally:
        zpage.close()
        ctx.close()
        page.close()


def test_crawl_and_traffic_roving_tabindex(ui_harness: UIHarness):
    """Crawl Explorer tree/list and Traffic rows maintain a single Tab stop, move tabindex on Arrow/Home/End, and preserve focus on re-render."""
    require_browser()
    scan_id = _seed_heavy_screens_data(ui_harness)
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        # --- 1. Crawl Explorer tree (.crawl-tree-row) ---
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector("#crawlSurface", state="visible")
        page.locator("button[data-mode='explorer']").click()
        page.wait_for_selector(".crawl-tree-row")

        tree_rows = page.locator(".crawl-tree-row")
        tree_count = tree_rows.count()
        assert tree_count >= 3
        assert page.locator('.crawl-tree-row[tabindex="0"]').count() == 1
        assert page.locator('.crawl-tree-row[tabindex="-1"]').count() == tree_count - 1

        page.locator('.crawl-tree-row[tabindex="0"]').focus()
        page.keyboard.press("Home")
        assert tree_rows.nth(0).evaluate("el => el === document.activeElement")
        assert tree_rows.nth(0).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowDown")
        assert tree_rows.nth(1).evaluate("el => el === document.activeElement")
        assert tree_rows.nth(1).get_attribute("tabindex") == "0"
        assert tree_rows.nth(0).get_attribute("tabindex") == "-1"
        assert page.locator('.crawl-tree-row[tabindex="0"]').count() == 1

        page.keyboard.press("End")
        assert tree_rows.nth(tree_count - 1).evaluate("el => el === document.activeElement")
        assert tree_rows.nth(tree_count - 1).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowUp")
        assert tree_rows.nth(tree_count - 2).evaluate("el => el === document.activeElement")
        focused_tree_id = tree_rows.nth(tree_count - 2).get_attribute("data-node-id")
        assert focused_tree_id

        # Trigger Explorer re-render via search input event without changing focus target
        page.evaluate("""() => {
            const inp = document.querySelector('#crawlSurface input[type="search"]');
            if (inp) inp.dispatchEvent(new Event('input', { bubbles: true }));
        }""")
        assert page.locator(f'.crawl-tree-row[data-node-id="{focused_tree_id}"]').evaluate(
            "el => el === document.activeElement"
        ), "Focus must stay on the same Crawl tree row after re-render"
        assert page.locator('.crawl-tree-row[tabindex="0"]').count() == 1

        # --- 2. Crawl List view (.crawl-list-surface tbody tr.crawl-clickable) ---
        page.locator("button[data-mode='list']").click()
        page.wait_for_selector(".crawl-list-surface table tbody tr.crawl-clickable")
        list_rows = page.locator(".crawl-list-surface table tbody tr.crawl-clickable")
        list_count = list_rows.count()
        assert list_count >= 3
        assert page.locator('.crawl-list-surface table tbody tr.crawl-clickable[tabindex="0"]').count() == 1
        assert page.locator('.crawl-list-surface table tbody tr.crawl-clickable[tabindex="-1"]').count() == list_count - 1

        page.locator('.crawl-list-surface table tbody tr.crawl-clickable[tabindex="0"]').focus()
        page.keyboard.press("Home")
        assert list_rows.nth(0).evaluate("el => el === document.activeElement")
        assert list_rows.nth(0).get_attribute("tabindex") == "0"

        page.keyboard.press("End")
        assert list_rows.nth(list_count - 1).evaluate("el => el === document.activeElement")
        assert list_rows.nth(list_count - 1).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowUp")
        assert list_rows.nth(list_count - 2).evaluate("el => el === document.activeElement")
        focused_list_id = list_rows.nth(list_count - 2).get_attribute("data-node-id")
        assert focused_list_id

        page.evaluate("""() => {
            const inp = document.querySelector('#crawlSurface input[type="search"]');
            if (inp) inp.dispatchEvent(new Event('input', { bubbles: true }));
        }""")
        assert page.locator(f'.crawl-list-surface table tbody tr.crawl-clickable[data-node-id="{focused_list_id}"]').evaluate(
            "el => el === document.activeElement"
        ), "Focus must stay on the same Crawl list row after re-render"
        assert page.locator('.crawl-list-surface table tbody tr.crawl-clickable[tabindex="0"]').count() == 1

        # --- 3. Traffic table rows (.traffic-row) ---
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector(".traffic-row")
        t_rows = page.locator(".traffic-row")
        t_count = t_rows.count()
        assert t_count >= 3
        assert page.locator('.traffic-row[tabindex="0"]').count() == 1
        assert page.locator('.traffic-row[tabindex="-1"]').count() == t_count - 1

        page.locator('.traffic-row[tabindex="0"]').focus()
        page.keyboard.press("Home")
        assert t_rows.nth(0).evaluate("el => el === document.activeElement")
        assert t_rows.nth(0).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowDown")
        assert t_rows.nth(1).evaluate("el => el === document.activeElement")
        assert t_rows.nth(1).get_attribute("tabindex") == "0"
        assert t_rows.nth(0).get_attribute("tabindex") == "-1"
        assert page.locator('.traffic-row[tabindex="0"]').count() == 1

        page.keyboard.press("End")
        assert t_rows.nth(t_count - 1).evaluate("el => el === document.activeElement")
        assert t_rows.nth(t_count - 1).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowUp")
        assert t_rows.nth(t_count - 2).evaluate("el => el === document.activeElement")
        focused_entry_id = t_rows.nth(t_count - 2).get_attribute("data-entry-id")
        assert focused_entry_id

        # Trigger Traffic re-render via search input event while row is focused -> focus stays on same entry
        page.evaluate("""() => {
            const inp = document.querySelector('#trafficSurface input[type="search"], #trafficSurface input[type="text"]');
            if (inp) inp.dispatchEvent(new Event('input', { bubbles: true }));
        }""")
        assert page.locator(f'.traffic-row[data-entry-id="{focused_entry_id}"]').evaluate(
            "el => el === document.activeElement"
        ), "Focus must stay on the same Traffic row after re-render"
        assert page.locator('.traffic-row[tabindex="0"]').count() == 1
    finally:
        page.close()


@pytest.mark.parametrize(
    ("width", "height", "dsf"),
    [
        pytest.param(768, 1024, 1, id="768"),
        pytest.param(640, 450, 2, id="640-dsf2-zoom200"),
        pytest.param(390, 844, 3, id="390"),
    ],
)
def test_narrow_sidebar_nav_group_labels_single_line_no_overlap(
    ui_harness: UIHarness, width: int, height: int, dsf: int
):
    """At <=768px (including 640@2x and 390@3x), sidebar nav group labels stay single-line and never overlap toggles."""
    require_browser()
    ui_harness.seed_representative_scans()
    ctx = ui_harness._browser.new_context(
        viewport={"width": width, "height": height},
        device_scale_factor=dsf,
    )
    ui_harness._contexts.append(ctx)
    page = ctx.new_page()
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
            page.evaluate("(l) => { document.documentElement.lang = l; }", lang)
            page.wait_for_selector(".nav-group-heading .nav-group-label", state="visible")
            page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

            rows = page.evaluate("""() => {
                return Array.from(document.querySelectorAll('.nav-group-heading')).map((heading) => {
                    const label = heading.querySelector('.nav-group-label');
                    const toggle = heading.querySelector('.nav-group-toggle');
                    const lr = label.getBoundingClientRect();
                    const tr = toggle.getBoundingClientRect();
                    const cs = getComputedStyle(label);
                    const lh = parseFloat(cs.lineHeight) || (parseFloat(cs.fontSize) * 1.4);
                    const padY = (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
                    const range = document.createRange();
                    range.selectNodeContents(label);
                    const lineCount = range.getClientRects().length;
                    const overlaps = (
                        Math.min(lr.right, tr.right) > Math.max(lr.left, tr.left) + 1
                        && Math.min(lr.bottom, tr.bottom) > Math.max(lr.top, tr.top) + 1
                    );
                    return {
                        id: label.id,
                        text: (label.textContent || '').trim(),
                        lineCount,
                        labelHeight: lr.height,
                        maxSingleLineHeight: lh * 1.6 + padY + 2,
                        scrollWidth: label.scrollWidth,
                        clientWidth: label.clientWidth,
                        overlaps,
                        toggleWidth: tr.width,
                        toggleHeight: tr.height,
                    };
                });
            }""")
            assert len(rows) >= 4
            for r in rows:
                assert r["lineCount"] == 1, f"[{lang} {width}@{dsf}x] {r['id']} wrapped to {r['lineCount']} lines: {r}"
                assert r["labelHeight"] <= r["maxSingleLineHeight"], f"[{lang} {width}@{dsf}x] {r['id']} too tall: {r}"
                assert r["scrollWidth"] <= r["clientWidth"] + 1, f"[{lang} {width}@{dsf}x] {r['id']} clipped: {r}"
                assert not r["overlaps"], f"[{lang} {width}@{dsf}x] {r['id']} overlaps toggle: {r}"
                assert r["toggleWidth"] >= 28 and r["toggleHeight"] >= 28, f"[{lang} {width}@{dsf}x] {r['id']} small tap target: {r}"

        # Verify expand/collapse still works at narrow width
        first_toggle = page.locator(".nav-group-toggle").first
        assert first_toggle.get_attribute("aria-expanded") == "true"
        first_toggle.click()
        assert first_toggle.get_attribute("aria-expanded") == "false"
        first_toggle.click()
        assert first_toggle.get_attribute("aria-expanded") == "true"
    finally:
        ctx.close()
