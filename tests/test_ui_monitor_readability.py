"""Headless readability and keyboard tests for /app#/monitor using the isolated UI harness."""
from __future__ import annotations

from typing import Any

import pytest

from tests.ui_harness import UIHarness, require_browser, ui_harness

LONG_TARGET = "https://enterprise-app.example.test/tenant-alpha/v2/security-portal/dashboard/overview"

LONG_CHECKS = [
    "reflected_cross_site_scripting_extended_dom_context",
    "sql_injection_time_based_blind_verification",
    "server_side_template_injection_sandbox_escape",
    "open_redirect_header_injection_chain",
    "broken_object_level_authorization_idor_probe",
    "cross_site_request_forgery_token_replay",
    "server_side_request_forgery_metadata_probe",
    "os_command_injection_argument_splitting",
    "xml_external_entity_out_of_band_check",
    "insecure_deserialization_gadget_detection",
    "jwt_algorithm_confusion_signature_bypass",
    "cors_credentialed_origin_reflection_audit",
    "http_request_smuggling_cl_te_desync",
    "path_traversal_normalized_dotdot_probe",
]

WIDTHS = [1440, 1280, 768, 640, 384]


def _build_heavy_monitor_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = [
        {
            "type": "scan_config",
            "timestamp": 1700000000,
            "data": {
                "url": LONG_TARGET,
                "depth": 4,
                "concurrency": 8,
                "timeout": 30,
                "checks": LONG_CHECKS,
                "fast_mode": True,
            },
        },
        {
            "type": "status",
            "timestamp": 1700000001,
            "data": {
                "state": "running",
                "message": f"Scanning {LONG_TARGET} (active attack phase)",
            },
        },
        {
            "type": "subphase",
            "timestamp": 1700000003,
            "data": {"subphase": "3a", "label": "Payload injection"},
        },
        {
            "type": "phase",
            "timestamp": 1700000002,
            "data": {"phase": "crawl"},
        },
    ]
    root_child = (
        f"{LONG_TARGET}/module-0/nested/endpoint/resource-item-000"
        "?session_scope=extended_audit_context&filter=active"
    )
    for i in range(20):
        url = (
            f"{LONG_TARGET}/module-{i}/nested/endpoint/resource-item-{i:03d}"
            "?session_scope=extended_audit_context&filter=active"
        )
        events.append({
            "type": "page_graph_update",
            "timestamp": 1700000003 + i,
            "data": {
                "url": url,
                "parent": LONG_TARGET if i == 0 else root_child,
                "depth": 1 if i == 0 else 2,
                "forms": 2,
                "inputs": 6,
                "params": 4,
            },
        })
        events.append({
            "type": "url_start",
            "timestamp": 1700000030 + i,
            "data": {"url": url},
        })
        if i < 18:
            events.append({
                "type": "url_complete",
                "timestamp": 1700000050 + i,
                "data": {"url": url},
            })

    for i in range(60):
        chk = LONG_CHECKS[i % len(LONG_CHECKS)]
        url = (
            f"{LONG_TARGET}/module-{i % 5}/nested/endpoint/resource-item-{i % 20:03d}"
            "?session_scope=extended_audit_context&filter=active"
        )
        events.append({
            "type": "payload_test",
            "timestamp": 1700000100 + i,
            "data": {
                "url": url,
                "field": f"organization_member_profile_custom_query_parameter_{i % 7}",
                "check_type": chk,
                "payload": f"'\"><svg/onload=confirm('vulix_synthetic_payload_marker_{i}')>//extended-vector-{i}",
            },
        })

    severities = ["critical", "high", "medium", "low"]
    for i in range(12):
        chk = LONG_CHECKS[i % len(LONG_CHECKS)]
        url = (
            f"{LONG_TARGET}/module-{i}/nested/endpoint/resource-item-{i:03d}"
            "?session_scope=extended_audit_context&filter=active"
        )
        events.append({
            "type": "finding",
            "timestamp": 1700000200 + i,
            "data": {
                "id": f"finding_synth_{i:03d}",
                "check_type": chk,
                "severity": severities[i % len(severities)],
                "url": url,
                "field_name": f"organization_member_profile_custom_query_parameter_{i}",
                "payload": f"'\"><svg/onload=confirm('vulix_finding_{i}')>",
                "evidence": (
                    f"Synthetic reflected payload observed unescaped in HTTP response body "
                    f"for parameter organization_member_profile_custom_query_parameter_{i}"
                ),
                "reproduction_steps": [
                    f"Navigate to {url}",
                    f"Submit payload in organization_member_profile_custom_query_parameter_{i}",
                ],
                "verified": i % 2 == 0,
                "verification_state": "reproduced" if i % 2 == 0 else "assumed",
                "confidence": "confirmed" if i % 2 == 0 else "likely",
            },
        })

    events.append({
        "type": "network",
        "timestamp": 1700000250,
        "data": {
            "method": "POST",
            "url": root_child,
            "status": 200,
            "request_headers": {
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Audit-Run": "synthetic-monitor-readability",
            },
            "request_body": "organization_member_profile_custom_query_parameter_0=" + "payload_segment_" * 12,
            "response_headers": {"Content-Type": "text/html; charset=utf-8"},
            "response_body": "<html><body>" + "response_body_line\n" * 20 + "</body></html>",
        },
    })
    return events


def _open_populated_monitor(ui_harness: UIHarness, page: Any, language: str) -> None:
    events = _build_heavy_monitor_events()
    page.add_init_script(
        f"document.addEventListener('DOMContentLoaded', () => document.documentElement.lang = '{language}')"
    )
    page.goto(f"{ui_harness.server_url}/app#/monitor", wait_until="domcontentloaded")
    page.wait_for_function(
        '() => Boolean(document.querySelector("#monitorModule")?.shadowRoot?.querySelector("#sepLeft"))'
    )
    page.evaluate(
        """(events) => {
            const frame = document.getElementById('monitorFrame');
            const w = frame && frame.contentWindow;
            if (!w || typeof w.dispatchLegacyEvent !== 'function') {
                throw new Error('dispatchLegacyEvent missing');
            }
            for (const ev of events) {
                w.dispatchLegacyEvent(ev);
            }
            window.postMessage({
                type: 'vulix:monitor-context',
                context: {
                    server_id: 'srv_synth',
                    run_id: 'run_synth',
                    scan_id: '20261026_100000',
                    status: 'scanning',
                    phase: 'attack',
                    target: events[0].data.url,
                    message: events[1].data.message,
                }
            }, window.location.origin);
        }""",
        events,
    )
    page.wait_for_function(
        """() => {
            const sr = document.getElementById('monitorModule')?.shadowRoot;
            return Boolean(
                sr
                && sr.querySelectorAll('#findingsPanel .finding-card').length >= 10
                && sr.querySelector('#scanConfigBar')?.getBoundingClientRect().height > 0
            );
        }"""
    )


def test_monitor_workspace_area_and_top_chrome(ui_harness: UIHarness):
    """(a) Main workspace panes and Crawl Map keep usable area and are not crushed by top chrome."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            _open_populated_monitor(ui_harness, page, lang)
            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.evaluate("() => window.scrollTo(0, 0)")
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                m = page.evaluate("""() => {
                    const host = document.getElementById('monitorModule');
                    const sr = host.shadowRoot;
                    const hostRect = host.getBoundingClientRect();
                    const mainRect = sr.querySelector('.main').getBoundingClientRect();
                    const cfgRect = sr.querySelector('#scanConfigBar').getBoundingClientRect();
                    const urlRect = sr.querySelector('#urlListPanel').getBoundingClientRect();
                    const sitemapRect = sr.querySelector('#sitemapCanvas').getBoundingClientRect();
                    return {
                        hostH: hostRect.height,
                        mainH: mainRect.height,
                        mainShareOfMonitor: hostRect.height > 0 ? mainRect.height / hostRect.height : 0,
                        cfgH: cfgRect.height,
                        urlH: urlRect.height,
                        sitemapH: sitemapRect.height,
                    };
                }""")
                assert m["cfgH"] <= 72, f"{lang}/{width}: #scanConfigBar too tall ({m['cfgH']}px)"
                assert m["urlH"] <= 44, f"{lang}/{width}: #urlListPanel collapsed height too tall ({m['urlH']}px)"
                assert m["mainH"] >= 240, f"{lang}/{width}: .main height crushed ({m['mainH']}px)"
                if width >= 768:
                    assert m["sitemapH"] >= 120, f"{lang}/{width}: Crawl Map crushed ({m['sitemapH']}px)"
                if width >= 1280:
                    assert m["mainShareOfMonitor"] >= 0.65, (
                        f"{lang}/{width}: .main occupies too little of Monitor ({m['mainShareOfMonitor']:.2f})"
                    )
    finally:
        page.close()


def test_monitor_no_duplicate_target_in_top_bar(ui_harness: UIHarness):
    """(b) Monitor config bar does not duplicate target URL already shown in /app shell header."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            _open_populated_monitor(ui_harness, page, lang)
            dup = page.evaluate("""() => {
                const sr = document.getElementById('monitorModule').shadowRoot;
                const isVis = (el) => {
                    if (!el) return false;
                    const b = el.getBoundingClientRect();
                    return b.width > 0 && b.height > 0 && getComputedStyle(el).visibility !== 'hidden';
                };
                const cfgUrl = sr.querySelector('#cfgUrl');
                const statusBar = sr.querySelector('.header .status-bar');
                return {
                    cfgUrlVisible: isVis(cfgUrl),
                    monitorStatusBarVisible: isVis(statusBar),
                };
            }""")
            assert not dup["cfgUrlVisible"], f"{lang}: #cfgUrl duplicates /app header target URL"
            assert not dup["monitorStatusBarVisible"], f"{lang}: Monitor header status-bar duplicates /app header"
    finally:
        page.close()


def test_monitor_current_test_tags_no_overflow_or_overlap(ui_harness: UIHarness):
    """(c) Current Test tag rows do not overflow horizontally, clip, overlap, or crush workspace."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            _open_populated_monitor(ui_harness, page, lang)
            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                res = page.evaluate("""() => {
                    const sr = document.getElementById('monitorModule').shadowRoot;
                    const ct = sr.querySelector('.current-test');
                    const ctRect = ct.getBoundingClientRect();
                    const auditTags = (selector) => {
                        const els = [...sr.querySelectorAll(selector)];
                        let outOfParent = 0, overlaps = 0;
                        const rects = els.map(e => {
                            const b = e.getBoundingClientRect();
                            if (b.right > ctRect.right + 1 || b.left < ctRect.left - 1) outOfParent++;
                            return b;
                        });
                        for (let i = 0; i < rects.length; i++) {
                            for (let j = i + 1; j < rects.length; j++) {
                                const a = rects[i], b = rects[j];
                                if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
                                    Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) {
                                    overlaps++;
                                }
                            }
                        }
                        return { count: els.length, outOfParent, overlaps };
                    };
                    return {
                        ctOverflow: ct.scrollWidth > ct.clientWidth + 1,
                        ctHeight: ctRect.height,
                        badges: auditTags('#checkBadges .check-badge'),
                        counters: auditTags('#checkCounters .check-counter'),
                    };
                }""")
                assert not res["ctOverflow"], f"{lang}/{width}: .current-test horizontal overflow"
                assert res["badges"]["count"] == len(LONG_CHECKS)
                assert res["counters"]["count"] == len(LONG_CHECKS)
                assert res["badges"]["outOfParent"] == 0 and res["badges"]["overlaps"] == 0, f"{lang}/{width}: {res['badges']}"
                assert res["counters"]["outOfParent"] == 0 and res["counters"]["overlaps"] == 0, f"{lang}/{width}: {res['counters']}"
                assert res["ctHeight"] <= 260, f"{lang}/{width}: .current-test too tall ({res['ctHeight']}px)"
    finally:
        page.close()


def test_monitor_right_pane_filters_and_buttons_not_clipped(ui_harness: UIHarness):
    """(d) Right pane Findings filters and pane header buttons stay within pane and viewport."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        for lang in ("ja", "en"):
            _open_populated_monitor(ui_harness, page, lang)
            for width in WIDTHS:
                height = 900 if width >= 1280 else (1024 if width == 768 else 800)
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                issues = page.evaluate("""() => {
                    const vw = window.innerWidth;
                    const sr = document.getElementById('monitorModule').shadowRoot;
                    const rightPanel = sr.querySelectorAll('.main > .panel')[2];
                    const paneRect = rightPanel.getBoundingClientRect();
                    const header = rightPanel.querySelector('.panel-header');
                    const problems = [];
                    if (header.scrollWidth > header.clientWidth + 1) {
                        problems.push(`header overflow: ${header.scrollWidth} > ${header.clientWidth}`);
                    }
                    for (const ctrl of header.querySelectorAll('select, input, button')) {
                        const b = ctrl.getBoundingClientRect();
                        if (b.width === 0 || b.height === 0) continue;
                        if (b.right > paneRect.right + 1) {
                            problems.push(`${ctrl.id || ctrl.className} right=${b.right.toFixed(1)} > pane=${paneRect.right.toFixed(1)}`);
                        }
                        if (b.right > vw + 1) {
                            problems.push(`${ctrl.id || ctrl.className} right=${b.right.toFixed(1)} > vw=${vw}`);
                        }
                        if (ctrl.tagName === 'SELECT' && ctrl.scrollWidth > ctrl.clientWidth + 2) {
                            problems.push(`${ctrl.id} select clipped: ${ctrl.scrollWidth} > ${ctrl.clientWidth}`);
                        }
                    }
                    return problems;
                }""")
                assert not issues, f"{lang}/{width}: right pane clipping: {issues}"
    finally:
        page.close()


def test_monitor_url_list_toggle_click_and_enter(ui_harness: UIHarness):
    """URL list toggle opens and closes via click and Enter in /app#/monitor."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_populated_monitor(ui_harness, page, "ja")
        host = page.locator("#monitorModule")
        toggle = host.locator("#urlListToggle")
        url_list = host.locator("#urlList")
        chevron = host.locator("#urlListChevron")
        count = host.locator("#urlListCount")

        assert count.inner_text().strip() == "20"
        assert toggle.get_attribute("aria-expanded") == "false"
        assert chevron.inner_text().strip() == "▸"
        assert url_list.evaluate("el => getComputedStyle(el).display") == "none"

        # Click to open
        toggle.click()
        assert toggle.get_attribute("aria-expanded") == "true"
        assert chevron.inner_text().strip() == "▾"
        assert url_list.evaluate("el => getComputedStyle(el).display") == "block"

        # Press Enter to close
        toggle.focus()
        page.keyboard.press("Enter")
        assert toggle.get_attribute("aria-expanded") == "false"
        assert chevron.inner_text().strip() == "▸"
        assert url_list.evaluate("el => getComputedStyle(el).display") == "none"

        # Press Enter to open again
        page.keyboard.press("Enter")
        assert toggle.get_attribute("aria-expanded") == "true"
        assert chevron.inner_text().strip() == "▾"
        assert url_list.evaluate("el => getComputedStyle(el).display") == "block"
    finally:
        page.close()


def test_monitor_min_font_sizes(ui_harness: UIHarness):
    """(f) Key Monitor labels and metrics respect the design system minimum font size (0.7rem / 11.2px)."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_populated_monitor(ui_harness, page, "ja")
        small = page.evaluate("""() => {
            const sr = document.getElementById('monitorModule').shadowRoot;
            const firstDet = sr.querySelector('details.fc-details');
            if (firstDet) firstDet.open = true;
            // Create a synthetic .sm-marker inside shadowRoot to measure ::after computed font-size
            const marker = document.createElement('div');
            marker.className = 'sm-marker';
            sr.querySelector('#sitemapCanvas').appendChild(marker);
            const selectors = [
                '.header-stat .lbl', '.header-stat .num', '#statFindings span', '#hypothesisCount',
                '.panel-header', '.panel-badge',
                '.ct-label', '.ct-meta-label', '.check-badge', '.check-counter',
                '.sev-badge', '.fc-meta-label', '.fc-meta-value', '.fc-confidence',
                '.fc-verified', '.fc-assumed', '.fc-detail-list', '.url-badge', '.ib-label', '.ib-btn',
                '.layout-preset-btn', '.center-tab', '.net-tab', '.sitemap-pill', '.ph-subphase',
                '.pane-header-btn', '#scanConfigBar', '#filterSeverity', '#filterVerification', '#filterSearch',
            ];
            const hypSpan = sr.querySelector('#statFindings span');
            const hypBadge = sr.querySelector('#hypothesisCount');
            if (!hypSpan || !/\\d+\\s+hyp/.test(hypSpan.textContent || '')) {
                return [{ sel: '#statFindings span', px: 0, error: 'missing hypothesis counter (>0 hyp)' }];
            }
            if (!hypBadge || !/\\d+\\s+hyp/.test(hypBadge.textContent || '')) {
                return [{ sel: '#hypothesisCount', px: 0, error: 'missing hypothesis badge (>0 hyp)' }];
            }
            const out = [];
            for (const sel of selectors) {
                const el = sr.querySelector(sel);
                if (!el) continue;
                const b = el.getBoundingClientRect();
                if (b.width === 0 && b.height === 0) continue;
                const px = parseFloat(getComputedStyle(el).fontSize);
                if (px < 11.2 - 0.05) {
                    out.push({ sel, px: Number(px.toFixed(2)) });
                }
            }
            const markerAfterPx = parseFloat(getComputedStyle(marker, '::after').fontSize);
            if (markerAfterPx < 11.2 - 0.05) {
                out.push({ sel: '.sm-marker::after', px: Number(markerAfterPx.toFixed(2)) });
            }
            marker.remove();
            return out;
        }""")
        assert not small, f"Monitor labels below 11.2px (0.7rem): {small}"
    finally:
        page.close()


def test_monitor_keyboard_toolbar_filters_and_lists(ui_harness: UIHarness):
    """Verify Tab reachability to toolbar & pane filters, and Arrow/Enter navigation in pane lists."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_populated_monitor(ui_harness, page, "ja")
        host = page.locator("#monitorModule")

        # 1. Tab reachability: layout preset toolbar -> intervention bar -> Crawl Map search -> Findings filters
        targets = [
            '[data-preset="standard"]',
            '#ibPause',
            '#smSearch',
            '#filterSeverity',
            '#filterVerification',
            '#filterSearch',
        ]
        # Start from the first preset button and Tab forward to verify all controls are in the tab order
        host.locator(targets[0]).focus()
        assert host.locator(targets[0]).evaluate(
            "el => el.getRootNode().activeElement === el"
        ), "Failed to focus layout toolbar preset button"

        for target_sel in targets[1:]:
            reached = False
            for _ in range(45):
                page.keyboard.press("Tab")
                if host.locator(target_sel).evaluate("el => el.getRootNode().activeElement === el"):
                    reached = True
                    break
            assert reached, f"Could not reach {target_sel} via sequential Tab"

        # 2. Crawl Map Explorer list: ArrowDown + Enter selects the next tree row
        host.locator("#smMode-explorer").click()
        host.locator('[aria-label="全展開"]').click()
        page.wait_for_function(
            "() => (document.getElementById('monitorModule')?.shadowRoot?.querySelectorAll('#smTree .sm-trow').length || 0) >= 2"
        )
        assert host.locator("#smTree").get_attribute("role") == "tree"
        rows = host.locator("#smTree .sm-trow")
        assert rows.count() >= 2
        rows.nth(0).focus()
        assert rows.nth(0).evaluate("el => el.getRootNode().activeElement === el"), "Tree row must be focusable"
        first_url = rows.nth(0).get_attribute("data-u")
        page.keyboard.press("ArrowDown")
        assert rows.nth(1).evaluate("el => el.getRootNode().activeElement === el"), "ArrowDown must move to next tree row"
        second_url = rows.nth(1).get_attribute("data-u")
        assert second_url != first_url
        page.keyboard.press("Enter")
        page.wait_for_function(
            "(u) => Boolean(document.getElementById('monitorModule')?.shadowRoot?.querySelector(`#smTree .sm-trow.sel[data-u=\"${CSS.escape(u)}\"]`))",
            arg=second_url,
        )
        assert host.locator(f'#smTree .sm-trow.sel[data-u="{second_url}"]').count() == 1

        # 3. Findings list: ArrowDown moves focus between finding cards and Enter activates card details
        cards = host.locator("#findingsPanel .finding-card")
        assert cards.count() >= 2
        cards.nth(0).focus()
        assert cards.nth(0).evaluate("el => el.getRootNode().activeElement === el"), "Finding card must be focusable"
        page.keyboard.press("ArrowDown")
        assert cards.nth(1).evaluate("el => el.getRootNode().activeElement === el"), "ArrowDown must move to next finding card"
        page.keyboard.press("Enter")
        page.wait_for_function(
            """() => {
                const card = document.getElementById('monitorModule')?.shadowRoot?.querySelectorAll('#findingsPanel .finding-card')[1];
                return Boolean(card && (card.classList.contains('is-active') || card.querySelector('details')?.open));
            }"""
        )
        assert cards.nth(1).evaluate("el => el.classList.contains('is-active') || Boolean(el.querySelector('details')?.open)")
    finally:
        page.close()


def test_monitor_roving_tabindex(ui_harness: UIHarness):
    """Monitor findings cards and Crawl Map tree rows maintain a single Tab stop, support Arrow/Home/End, and preserve focus across re-renders."""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=1440, height=900)
    page.route_web_socket("**/ws", lambda ws: None)
    try:
        _open_populated_monitor(ui_harness, page, "ja")
        host = page.locator("#monitorModule")

        # --- 1. Crawl Map Explorer tree (#smTree .sm-trow) ---
        host.locator("#smMode-explorer").click()
        host.locator('[aria-label="全展開"]').click()
        page.wait_for_function(
            "() => (document.getElementById('monitorModule')?.shadowRoot?.querySelectorAll('#smTree .sm-trow').length || 0) >= 3"
        )
        rows = host.locator("#smTree .sm-trow")
        row_count = rows.count()
        assert row_count >= 3

        # Exactly one Tab stop (tabindex=0) and all others tabindex=-1
        assert host.locator('#smTree .sm-trow[tabindex="0"]').count() == 1
        assert host.locator('#smTree .sm-trow[tabindex="-1"]').count() == row_count - 1

        # Focus active tab stop, move with ArrowDown / End / Home / ArrowUp and verify tabindex follows
        host.locator('#smTree .sm-trow[tabindex="0"]').focus()
        page.keyboard.press("Home")
        assert rows.nth(0).evaluate("el => el.getRootNode().activeElement === el")
        assert rows.nth(0).get_attribute("tabindex") == "0"
        assert host.locator('#smTree .sm-trow[tabindex="0"]').count() == 1

        page.keyboard.press("ArrowDown")
        assert rows.nth(1).evaluate("el => el.getRootNode().activeElement === el")
        assert rows.nth(1).get_attribute("tabindex") == "0"
        assert rows.nth(0).get_attribute("tabindex") == "-1"
        assert host.locator('#smTree .sm-trow[tabindex="0"]').count() == 1

        page.keyboard.press("End")
        assert rows.nth(row_count - 1).evaluate("el => el.getRootNode().activeElement === el")
        assert rows.nth(row_count - 1).get_attribute("tabindex") == "0"
        assert host.locator('#smTree .sm-trow[tabindex="0"]').count() == 1

        page.keyboard.press("ArrowUp")
        assert rows.nth(row_count - 2).evaluate("el => el.getRootNode().activeElement === el")
        assert rows.nth(row_count - 2).get_attribute("tabindex") == "0"
        focused_url = rows.nth(row_count - 2).get_attribute("data-u")
        assert focused_url

        # Re-render Crawl Map tree while focused -> focus stays on the same data-u row
        page.evaluate("() => document.getElementById('monitorFrame').contentWindow._sitemapRerender()")
        assert host.locator(f'#smTree .sm-trow[data-u="{focused_url}"]').evaluate(
            "el => el.getRootNode().activeElement === el"
        ), "Focus must stay on the same Crawl Map tree row after re-render"
        assert host.locator(f'#smTree .sm-trow[data-u="{focused_url}"]').get_attribute("tabindex") == "0"
        assert host.locator('#smTree .sm-trow[tabindex="0"]').count() == 1

        # --- 2. Findings panel (#findingsPanel .finding-card) ---
        cards = host.locator("#findingsPanel .finding-card")
        card_count = cards.count()
        assert card_count >= 3

        # Exactly one Tab stop (tabindex=0) and all others tabindex=-1
        assert host.locator('#findingsPanel .finding-card[tabindex="0"]').count() == 1
        assert host.locator('#findingsPanel .finding-card[tabindex="-1"]').count() == card_count - 1

        host.locator('#findingsPanel .finding-card[tabindex="0"]').focus()
        page.keyboard.press("Home")
        assert cards.nth(0).evaluate("el => el.getRootNode().activeElement === el")
        assert cards.nth(0).get_attribute("tabindex") == "0"

        page.keyboard.press("ArrowDown")
        assert cards.nth(1).evaluate("el => el.getRootNode().activeElement === el")
        assert cards.nth(1).get_attribute("tabindex") == "0"
        assert cards.nth(0).get_attribute("tabindex") == "-1"
        assert host.locator('#findingsPanel .finding-card[tabindex="0"]').count() == 1

        page.keyboard.press("End")
        assert cards.nth(card_count - 1).evaluate("el => el.getRootNode().activeElement === el")
        assert cards.nth(card_count - 1).get_attribute("tabindex") == "0"
        assert host.locator('#findingsPanel .finding-card[tabindex="0"]').count() == 1

        page.keyboard.press("ArrowUp")
        assert cards.nth(card_count - 2).evaluate("el => el.getRootNode().activeElement === el")
        assert cards.nth(card_count - 2).get_attribute("tabindex") == "0"
        focused_url_text = cards.nth(card_count - 2).locator(".fc-url").inner_text()

        # Re-render findings via replaceFindings with the same findings -> focus stays on the same card
        finding_events = [ev["data"] for ev in _build_heavy_monitor_events() if ev["type"] == "finding"]
        page.evaluate(
            "(items) => document.getElementById('monitorFrame').contentWindow.replaceFindings(items)",
            finding_events,
        )
        assert host.locator('#findingsPanel .finding-card[tabindex="0"]').count() == 1
        active_card_url = page.evaluate("""() => {
            const sr = document.getElementById('monitorModule').shadowRoot;
            const el = sr.activeElement;
            return el && el.classList.contains('finding-card') ? (el.querySelector('.fc-url')?.textContent || '') : null;
        }""")
        assert active_card_url == focused_url_text, "Focus must stay on the same finding card after replaceFindings"

        # Re-render findings without the previously focused card -> focus falls back to first card
        subset = [item for item in finding_events if item.get("url") != focused_url_text]
        assert len(subset) < len(finding_events)
        page.evaluate(
            "(items) => document.getElementById('monitorFrame').contentWindow.replaceFindings(items)",
            subset,
        )
        assert host.locator('#findingsPanel .finding-card[tabindex="0"]').count() == 1
        assert host.locator("#findingsPanel .finding-card").nth(0).evaluate(
            "el => el.getRootNode().activeElement === el"
        ), "Focus must fall back to the first finding card when focused card is removed"
    finally:
        page.close()
