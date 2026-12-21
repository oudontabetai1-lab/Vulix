"""Headless touch E2E tests for context-help, Setup, Monitor, Crawl, and Traffic.

Verifies touch interactions with Playwright `has_touch=True` and `is_mobile=True`
at mobile (390x844, device_scale_factor=3) and tablet (768x1024) viewports:
  (a) context-help (i) tap opens a pinned dialog readable without hover and
      closes on outside tap;
  (b) Setup check (i) and (i) beside disabled controls open via tap;
  (c) Monitor, Crawl, and Traffic list rows can be tapped to select/open details;
  (d) popovers remain inside the viewport bounds;
  (e) tapping (i) does not accidentally toggle checkboxes, delete items, or start scans.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from tests.ui_harness import UIHarness, require_browser, ui_harness

TOUCH_VIEWPORTS = [
    pytest.param(390, 844, 3, id="mobile-390x844-dpr3"),
    pytest.param(768, 1024, 1, id="tablet-768x1024-dpr1"),
]


def _new_touch_page(
    ui_harness: UIHarness,
    width: int,
    height: int,
    device_scale_factor: int = 1,
) -> tuple[Any, Any]:
    if not ui_harness._browser:
        raise RuntimeError("Browser is not initialized")
    context = ui_harness._browser.new_context(
        viewport={"width": width, "height": height},
        has_touch=True,
        is_mobile=True,
        device_scale_factor=device_scale_factor,
    )
    ui_harness._contexts.append(context)
    page = context.new_page()
    errors: list[str] = []
    ui_harness._page_errors[page] = errors
    page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
    page.on(
        "console",
        lambda msg: errors.append(f"console[{msg.type}]: {msg.text}")
        if msg.type == "error"
        else None,
    )
    page.route_web_socket("**/ws", lambda ws: None)
    return context, page


def _assert_popover_within_viewport(page: Any, selector: str, width: int, height: int) -> dict[str, float]:
    box = page.locator(selector).first.evaluate(
        """(el) => {
            const r = el.getBoundingClientRect();
            return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
        }"""
    )
    assert box["width"] > 0 and box["height"] > 0, f"Popover {selector} has zero size: {box}"
    assert box["left"] >= -1, f"Popover {selector} overflows left edge: {box}"
    assert box["top"] >= -1, f"Popover {selector} overflows top edge: {box}"
    assert box["right"] <= width + 1, f"Popover {selector} overflows right edge ({width}): {box}"
    assert box["bottom"] <= height + 1, f"Popover {selector} overflows bottom edge ({height}): {box}"
    return box


def _seed_touch_scan(ui_harness: UIHarness) -> str:
    scan_id = "20260401_120000_touch"
    d = ui_harness.output_dir / scan_id
    d.mkdir(parents=True, exist_ok=True)
    summary = {
        "scan_id": scan_id,
        "target": "http://store.internal.local",
        "status": "done",
        "findings_count": 2,
        "confirmed_findings_count": 1,
        "findings": [
            {
                "id": "f_touch_1",
                "check_type": "xss",
                "severity": "high",
                "confidence": "confirmed",
                "verified": True,
                "url": "http://store.internal.local/search?q=test",
                "field_name": "q",
                "payload": "<script>alert(1)</script>",
                "evidence": "Reflected payload in response body",
                "reproduction_steps": ["Open /search?q=test", "Observe reflected script"],
            },
            {
                "id": "f_touch_2",
                "check_type": "sqli",
                "severity": "medium",
                "confidence": "tentative",
                "verified": False,
                "url": "http://store.internal.local/items?id=2",
                "field_name": "id",
                "payload": "' OR 1=1--",
                "evidence": "SQL error string observed",
                "reproduction_steps": ["Open /items?id=2"],
            },
        ],
    }
    (d / "summary.json").write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    (d / "evidence.json").write_text(
        json.dumps(
            {
                "target": "http://store.internal.local",
                "scan_date": "2026-04-01T12:00:00",
                "status": "done",
                "mode": "normal",
                "coverage": {"pages_crawled": 3, "forms_tested": 1},
                "visited_urls": [
                    "http://store.internal.local/",
                    "http://store.internal.local/search?q=test",
                    "http://store.internal.local/items?id=2",
                ],
                "pages": [
                    {"url": "http://store.internal.local/", "depth": 0, "forms": 0, "form_details": []},
                    {
                        "url": "http://store.internal.local/search?q=test",
                        "depth": 1,
                        "forms": 1,
                        "form_details": [
                            {"action": "http://store.internal.local/search", "method": "get", "fields": [{"name": "q", "type": "text"}]}
                        ],
                    },
                    {"url": "http://store.internal.local/items?id=2", "depth": 1, "forms": 0, "form_details": []},
                ],
                "findings": summary["findings"],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    traffic_entries = [
        {
            "id": f"req_{i}",
            "method": "GET" if i % 2 == 0 else "POST",
            "url": f"http://store.internal.local/api/item/{i}",
            "request_headers": {"User-Agent": "VulixTouchTest/1.0"},
            "response_headers": {"Content-Type": "application/json"},
            "post_data": f"payload={i}" if i % 2 == 1 else "",
            "status": 200,
            "source": "browser",
            "ts": 1700000000.0 + i,
        }
        for i in range(5)
    ]
    (d / "http_requests.jsonl").write_text(
        "\n".join(json.dumps(e) for e in traffic_entries),
        encoding="utf-8",
    )
    return scan_id


@pytest.mark.parametrize(("width", "height", "dsf"), TOUCH_VIEWPORTS)
def test_touch_context_help_open_read_outside_close_and_viewport(
    ui_harness: UIHarness, width: int, height: int, dsf: int
):
    """(a)(d) Tapping context-help (i) opens a pinned dialog inside viewport and closes on outside tap."""
    require_browser()
    ui_harness.seed_representative_scans()
    context, page = _new_touch_page(ui_harness, width, height, dsf)
    try:
        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.wait_for_selector("#summarySurface", state="visible")
        trigger = page.locator("#summarySurface button.context-help-trigger").first
        trigger.wait_for(state="visible")
        trigger.scroll_into_view_if_needed()
        trigger.tap()

        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")
        # Readable pinned body without relying on hover tooltip
        assert popover.locator("section p").count() >= 5
        assert popover.locator("button.context-help-close").is_visible()
        body_text = popover.inner_text().strip()
        assert len(body_text) > 40

        box = _assert_popover_within_viewport(page, "aside.context-help-popover[role='dialog']", width, height)
        print(f"[touch-a-d] {width}x{height}@{dsf}x portal popover={box}")

        # Tap outside the popover (top-left corner or safe outside coordinate)
        outside_x = 4 if box["left"] > 10 else width - 4
        outside_y = 4 if box["top"] > 10 else height - 4
        page.touchscreen.tap(outside_x, outside_y)
        popover.wait_for(state="detached")
        ui_harness.assert_no_errors(page)
    finally:
        context.close()


@pytest.mark.parametrize(("width", "height", "dsf"), TOUCH_VIEWPORTS)
def test_touch_setup_check_info_disabled_neighbor_and_no_accidental_actions(
    ui_harness: UIHarness, width: int, height: int, dsf: int
):
    """(b)(d)(e) Tap Setup check (i) and (i) beside disabled controls without triggering toggles, deletes, or scan start."""
    require_browser()
    scan_id = _seed_touch_scan(ui_harness)
    context, page = _new_touch_page(ui_harness, width, height, dsf)
    mutating_requests: list[str] = []

    def _record_request(req):
        if req.method in ("POST", "PUT", "PATCH", "DELETE"):
            mutating_requests.append(f"{req.method} {req.url}")

    page.on("request", _record_request)
    try:
        page.goto(f"{ui_harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.wait_for_selector("#setupSurface", state="visible")
        page.wait_for_selector(".setup-check-item", state="attached")

        # Ensure Checks tab is active
        page.locator("#setupTab-checks").tap()
        page.wait_for_selector("#setupPanel-checks", state="visible")

        # (b)(e) Tap check (i) on an enabled check item and verify checkbox state does NOT toggle
        row = page.locator(".setup-check-item").filter(has=page.locator("input:enabled")).first
        row.scroll_into_view_if_needed()
        checkbox = row.locator("input[type='checkbox']")
        before_checked = checkbox.is_checked()
        info_btn = row.locator(".setup-check-info")
        info_btn.tap()

        check_popover = page.locator(".setup-check-popover")
        check_popover.wait_for(state="visible")
        check_box = _assert_popover_within_viewport(page, ".setup-check-popover", width, height)
        assert len(check_popover.inner_text().strip()) > 20
        assert checkbox.is_checked() == before_checked, "Tapping check (i) must not toggle its checkbox"
        print(f"[touch-b-check] {width}x{height}@{dsf}x check_popover={check_box}")

        # Close check popover via close button tap
        check_popover.locator(".setup-check-popover-close").tap()
        check_popover.wait_for(state="detached")
        assert checkbox.is_checked() == before_checked

        # (b)(e) Tap context-help (i) beside a not-applicable (disabled in normal mode) toggle in AI tab
        page.locator("#setupTab-ai").tap()
        ai_panel = page.locator("#setupPanel-ai")
        ai_panel.wait_for(state="visible")
        disclosure = ai_panel.locator("details.setup-disclosure")
        if disclosure.get_attribute("open") is None:
            disclosure.locator("summary").tap()
        expl_checkbox = ai_panel.locator("#field_toggles_exploration_only_profile")
        assert expl_checkbox.is_disabled(), "exploration_only_profile checkbox must be disabled in normal mode"
        assert expl_checkbox.evaluate("el => Boolean(el.closest('.not-applicable'))")
        expl_before = expl_checkbox.is_checked()
        expl_trigger = ai_panel.locator('button.context-help-trigger[data-context-help-for="setup.exploration_only_profile"]')
        expl_trigger.scroll_into_view_if_needed()
        expl_trigger.tap()

        expl_popover = page.locator("aside.context-help-popover[role='dialog']")
        expl_popover.wait_for(state="visible")
        expl_box = _assert_popover_within_viewport(page, "aside.context-help-popover[role='dialog']", width, height)
        assert expl_checkbox.is_checked() == expl_before, "Tapping (i) beside toggle must not change checkbox state"
        print(f"[touch-b-notapp] {width}x{height}@{dsf}x expl_popover={expl_box}")
        expl_popover.locator("button.context-help-close").tap()
        expl_popover.wait_for(state="detached")

        # (b)(e) Tap context-help (i) beside Setup preflight readiness and disabled buttons in Findings
        preflight_trigger = page.locator('#setupSurface button.context-help-trigger[data-context-help-for="setup.preflight_readiness"]')
        preflight_trigger.scroll_into_view_if_needed()
        preflight_trigger.tap()
        preflight_popover = page.locator("aside.context-help-popover[role='dialog']")
        preflight_popover.wait_for(state="visible")
        preflight_box = _assert_popover_within_viewport(page, "aside.context-help-popover[role='dialog']", width, height)
        print(f"[touch-b-preflight] {width}x{height}@{dsf}x preflight_popover={preflight_box}")
        preflight_popover.locator("button.context-help-close").tap()
        preflight_popover.wait_for(state="detached")

        # (b)(e) Tap context-help (i) beside disabled action buttons on Findings
        page.goto(f"{ui_harness.server_url}/app#/findings?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector("#findingsSurface .findings-list-card", state="visible")
        page.locator("#findingsSurface .findings-list-card").first.tap()
        page.wait_for_selector("#findingsSurface .findings-detail-pane button:disabled", state="visible")
        disabled_btn_count = page.locator("#findingsSurface .findings-detail-pane button:disabled").count()
        assert disabled_btn_count >= 1
        findings_trigger = page.locator('#findingsSurface button.context-help-trigger[data-context-help-for="findings.reverify_and_evidence"]')
        findings_trigger.scroll_into_view_if_needed()
        findings_trigger.tap()
        findings_popover = page.locator("aside.context-help-popover[role='dialog']")
        findings_popover.wait_for(state="visible")
        findings_box = _assert_popover_within_viewport(page, "aside.context-help-popover[role='dialog']", width, height)
        print(f"[touch-b-disabled-btn] {width}x{height}@{dsf}x findings_popover={findings_box} disabled_btns={disabled_btn_count}")
        findings_popover.locator("button.context-help-close").tap()
        findings_popover.wait_for(state="detached")

        # (b)(e) Tap context-help (i) beside intervention buttons in Monitor
        page.goto(f"{ui_harness.server_url}/app#/monitor", wait_until="domcontentloaded")
        page.wait_for_function(
            """() => {
                const host = document.getElementById('monitorModule');
                return Boolean(host && host.shadowRoot && host.shadowRoot.querySelector('button.context-help-trigger[data-context-help-for="monitor.pause_resume_stop"]'));
            }"""
        )
        mon_trigger = page.locator('#monitorModule >> button.context-help-trigger[data-context-help-for="monitor.pause_resume_stop"]')
        mon_trigger.scroll_into_view_if_needed()
        mon_trigger.tap()

        mon_popover = page.locator("aside.context-help-popover[role='dialog']")
        mon_popover.wait_for(state="visible")
        mon_box = _assert_popover_within_viewport(page, "aside.context-help-popover[role='dialog']", width, height)
        print(f"[touch-b-monitor] {width}x{height}@{dsf}x mon_popover={mon_box}")
        mon_popover.locator("button.context-help-close").tap()
        mon_popover.wait_for(state="detached")

        # (e) No mutating requests (scan start, delete, intervention) were sent
        assert not mutating_requests, f"Unexpected mutating requests during touch help taps: {mutating_requests}"
        ui_harness.assert_no_errors(page)
    finally:
        context.close()


@pytest.mark.parametrize(("width", "height", "dsf"), TOUCH_VIEWPORTS)
def test_touch_list_rows_select_and_open_details_monitor_crawl_traffic(
    ui_harness: UIHarness, width: int, height: int, dsf: int
):
    """(c) Tapping list rows in Monitor, Crawl, and Traffic selects the row and opens details."""
    require_browser()
    scan_id = _seed_touch_scan(ui_harness)
    context, page = _new_touch_page(ui_harness, width, height, dsf)
    try:
        # 1. Monitor: seed findings into Monitor shadow DOM and tap a finding card's details summary
        page.goto(f"{ui_harness.server_url}/app#/monitor", wait_until="domcontentloaded")
        page.wait_for_function(
            """() => {
                const host = document.getElementById('monitorModule');
                const frame = document.getElementById('monitorFrame');
                return Boolean(
                    host && host.shadowRoot && host.shadowRoot.querySelector('#findingsPanel')
                    && frame && frame.contentWindow && typeof frame.contentWindow.replaceFindings === 'function'
                );
            }"""
        )
        page.evaluate(
            """() => {
                const frame = document.getElementById('monitorFrame');
                frame.contentWindow.replaceFindings([
                    {
                        check_type: 'xss',
                        severity: 'high',
                        confidence: 'confirmed',
                        verified: true,
                        url: 'http://store.internal.local/search?q=test',
                        field_name: 'q',
                        payload: '<script>alert(1)</script>',
                        evidence: 'Reflected payload in response body',
                        reproduction_steps: ['Open /search?q=test', 'Observe reflected script'],
                    },
                ]);
            }"""
        )
        card = page.locator("#monitorModule >> #findingsPanel .finding-card").first
        card.wait_for(state="visible")
        card.scroll_into_view_if_needed()
        summary_el = card.locator("details.fc-details > summary")
        summary_el.tap()
        assert card.locator("details.fc-details").evaluate("el => el.open === true"), (
            "Tapping Monitor finding details summary must open details"
        )

        # 2. Crawl: switch to Explorer mode, tap a tree row, and verify detail pane reflects it
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector("#crawlSurface", state="visible")
        explorer_btn = page.locator("#crawlSurface button[data-mode='explorer']")
        explorer_btn.wait_for(state="visible")
        explorer_btn.tap()
        page.wait_for_selector("#crawlSurface .crawl-tree-row", state="visible")
        crawl_rows = page.locator("#crawlSurface .crawl-tree-row")
        assert crawl_rows.count() >= 2
        target_crawl_row = crawl_rows.filter(has_text="/search").first
        if target_crawl_row.count() == 0:
            target_crawl_row = crawl_rows.nth(1)
        tapped_row_text = target_crawl_row.inner_text().strip()
        target_crawl_row.scroll_into_view_if_needed()
        target_crawl_row.tap()
        detail_drawer = page.locator("#crawlSurface .crawl-explorer-detail").first
        detail_drawer.wait_for(state="visible")
        detail_text = detail_drawer.inner_text()
        assert "/search" in detail_text or "/items" in detail_text, (
            f"Crawl detail did not show tapped row-specific path (row={tapped_row_text!r}): {detail_text!r}"
        )

        # 3. Traffic: tap a traffic row and verify selection + detail pane update
        page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector("#trafficSurface .traffic-row", state="visible")
        t_rows = page.locator("#trafficSurface .traffic-row")
        assert t_rows.count() >= 2
        second_row = t_rows.nth(1)
        second_row.scroll_into_view_if_needed()
        second_row.tap()
        assert second_row.get_attribute("aria-selected") == "true"
        assert "active" in (second_row.get_attribute("class") or "")
        traffic_detail = page.locator("#trafficSurface .traffic-detail-pane, #trafficSurface #trafficDetailPane").first
        traffic_detail.wait_for(state="visible")
        assert "/api/item/1" in traffic_detail.inner_text()

        ui_harness.assert_no_errors(page)
    finally:
        context.close()
