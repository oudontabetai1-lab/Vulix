"""Headless Chromium E2E tests for P1 Context Help placement across /app screens."""
from __future__ import annotations

import pytest

from tests.ui_harness import (
    STANDARD_VIEWPORTS,
    UIHarness,
    require_browser,
    ui_harness,
)


def _open_route(page, server_url: str, route_hash: str, surface_selector: str) -> None:
    page.goto(f"{server_url}/app{route_hash}", wait_until="domcontentloaded")
    page.locator(surface_selector).wait_for(state="visible")


def _assert_popover_interaction_no_side_effects(page, trigger, expected_help_id: str) -> None:
    """Open via click & Enter, close via Escape with focus restoration, and verify URL stays unchanged."""
    url_before = page.url
    trigger.scroll_into_view_if_needed()
    trigger.wait_for(state="visible")
    assert trigger.get_attribute("type") == "button"
    assert trigger.get_attribute("data-context-help-id") == expected_help_id

    # 1. Open via click
    trigger.click()
    popover = page.locator("aside.context-help-popover[role='dialog']")
    popover.wait_for(state="visible")
    assert popover.count() == 1
    assert page.url == url_before

    # Close via Escape and verify focus restored to trigger
    page.keyboard.press("Escape")
    popover.wait_for(state="detached")
    assert page.evaluate(
        "(id) => document.activeElement && document.activeElement.getAttribute('data-context-help-id') === id",
        expected_help_id,
    ) is True
    assert page.url == url_before

    # 2. Open via Enter
    trigger.focus()
    page.keyboard.press("Enter")
    popover.wait_for(state="visible")
    assert popover.count() == 1
    assert page.url == url_before

    # Close via Escape and verify focus restored to trigger
    page.keyboard.press("Escape")
    popover.wait_for(state="detached")
    assert page.evaluate(
        "(id) => document.activeElement && document.activeElement.getAttribute('data-context-help-id') === id",
        expected_help_id,
    ) is True
    assert page.url == url_before


def test_p1_context_help_placed_once_per_screen(ui_harness: UIHarness):
    """All 10 newly placed non-Monitor P1 context-help IDs appear exactly once on their respective screens."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        # 1. Portal (3 IDs; portal.progress_denominator is deferred to Monitor)
        _open_route(page, ui_harness.server_url, "#/portal", "#summarySurface")
        page.wait_for_selector('#summarySurface [data-context-help-id="portal.scan_id"]', state="visible")
        for help_id in (
            "portal.scan_id",
            "portal.confirmed_vs_total_findings",
            "portal.latest_vs_history",
        ):
            assert page.locator(f'[data-context-help-id="{help_id}"]').count() == 1, f"Expected 1 trigger for {help_id}"
        assert page.locator('[data-context-help-id="portal.progress_denominator"]').count() == 0

        # 2. Setup (3 IDs across tabs)
        _open_route(page, ui_harness.server_url, "#/setup", "#setupSurface")
        page.wait_for_selector('#setupSurface [data-context-help-id="setup.scope_and_exclusions"]', state="visible")
        for help_id in (
            "setup.scope_and_exclusions",
            "setup.auth_configured_vs_authenticated",
            "setup.concurrency_and_limits",
        ):
            assert page.locator(f'#setupSurface [data-context-help-id="{help_id}"]').count() == 1, (
                f"Expected 1 trigger for {help_id}"
            )

        # 3. Crawl (1 ID)
        _open_route(page, ui_harness.server_url, "#/crawl", "#crawlSurface")
        page.wait_for_selector('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]', state="visible")
        assert page.locator('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]').count() == 1

        # 4. Traffic (1 ID)
        _open_route(page, ui_harness.server_url, "#/traffic", "#trafficSurface")
        page.wait_for_selector('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]', state="visible")
        assert page.locator('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]').count() == 1

        # 5. Agent Skills (1 ID)
        _open_route(page, ui_harness.server_url, "#/agent-skills", "#agentSkillsSurface")
        page.wait_for_selector('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]', state="visible")
        assert page.locator('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]').count() == 1

        # 6. Settings (1 ID)
        _open_route(page, ui_harness.server_url, "#/settings", "#settingsSurface")
        page.wait_for_selector('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]', state="visible")
        assert page.locator('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]').count() == 1

        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


def test_p1_context_help_click_enter_escape_focus_and_no_side_effects(ui_harness: UIHarness):
    """Opening with click/Enter and closing with Escape restores focus and does not mutate state or URL."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        # Portal
        _open_route(page, ui_harness.server_url, "#/portal", "#summarySurface")
        page.wait_for_selector('#summarySurface [data-context-help-id="portal.scan_id"]', state="visible")
        for help_id in (
            "portal.scan_id",
            "portal.confirmed_vs_total_findings",
            "portal.latest_vs_history",
        ):
            _assert_popover_interaction_no_side_effects(
                page,
                page.locator(f'#summarySurface [data-context-help-id="{help_id}"]'),
                help_id,
            )

        # Setup (verify active tab & mode remain unchanged)
        _open_route(page, ui_harness.server_url, "#/setup", "#setupSurface")
        page.wait_for_selector('#setupSurface [data-context-help-id="setup.scope_and_exclusions"]', state="visible")
        for tab_id, help_id in (
            ("crawl", "setup.scope_and_exclusions"),
            ("auth", "setup.auth_configured_vs_authenticated"),
            ("advanced", "setup.concurrency_and_limits"),
        ):
            page.locator(f"#setupTab-{tab_id}").click()
            page.locator(f"#setupPanel-{tab_id}").wait_for(state="visible")
            mode_before = page.locator(".setup-mode-btn.active").get_attribute("data-mode")
            _assert_popover_interaction_no_side_effects(
                page,
                page.locator(f'#setupPanel-{tab_id} [data-context-help-id="{help_id}"]'),
                help_id,
            )
            assert page.locator(f"#setupTab-{tab_id}").get_attribute("aria-selected") == "true"
            assert page.locator(".setup-mode-btn.active").get_attribute("data-mode") == mode_before

        # Crawl
        _open_route(page, ui_harness.server_url, "#/crawl", "#crawlSurface")
        page.wait_for_selector('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]', state="visible")
        scan_val_before = page.locator("#crawlSurface select.crawl-select").first.input_value()
        _assert_popover_interaction_no_side_effects(
            page,
            page.locator('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]'),
            "crawl.scope_and_auth_boundary",
        )
        assert page.locator("#crawlSurface select.crawl-select").first.input_value() == scan_val_before

        # Traffic
        _open_route(page, ui_harness.server_url, "#/traffic", "#trafficSurface")
        page.wait_for_selector('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]', state="visible")
        method_before = page.locator("#trafficSurface select.traffic-filter-select").first.input_value()
        _assert_popover_interaction_no_side_effects(
            page,
            page.locator('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]'),
            "traffic.empty_vs_failed_capture",
        )
        assert page.locator("#trafficSurface select.traffic-filter-select").first.input_value() == method_before

        # Agent Skills
        _open_route(page, ui_harness.server_url, "#/agent-skills", "#agentSkillsSurface")
        page.wait_for_selector('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]', state="visible")
        _assert_popover_interaction_no_side_effects(
            page,
            page.locator('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]'),
            "skills.available_enabled_executed",
        )

        # Settings
        _open_route(page, ui_harness.server_url, "#/settings", "#settingsSurface")
        page.wait_for_selector('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]', state="visible")
        mode_select_before = page.locator("#configModeSelect").input_value()
        _assert_popover_interaction_no_side_effects(
            page,
            page.locator('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]'),
            "settings.secret_scope_and_audit",
        )
        assert page.locator("#configModeSelect").input_value() == mode_select_before

        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


@pytest.mark.parametrize(
    "label,width,height,scale",
    [
        ("1440", 1440, 900, 1),
        ("1280", 1280, 800, 1),
        ("768", 768, 1024, 1),
        ("zoom200", 640, 400, 2),
    ],
)
def test_p1_context_help_popover_stays_within_viewport(
    ui_harness: UIHarness, label: str, width: int, height: int, scale: int
):
    """Context-help popovers stay inside the viewport at 1440, 1280, 768, and 200% zoom (640x400@2x)."""
    require_browser()
    context = ui_harness._browser.new_context(
        viewport={"width": width, "height": height},
        device_scale_factor=scale,
    )
    page = context.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
    page.on("console", lambda msg: errors.append(f"console: {msg.text}") if msg.type == "error" else None)

    checks = [
        ("#/portal", "#summarySurface", "portal.confirmed_vs_total_findings"),
        ("#/setup", "#setupSurface", "setup.scope_and_exclusions"),
        ("#/crawl", "#crawlSurface", "crawl.scope_and_auth_boundary"),
        ("#/traffic", "#trafficSurface", "traffic.empty_vs_failed_capture"),
        ("#/agent-skills", "#agentSkillsSurface", "skills.available_enabled_executed"),
        ("#/settings", "#settingsSurface", "settings.secret_scope_and_audit"),
    ]

    try:
        for route_hash, surface_sel, help_id in checks:
            _open_route(page, ui_harness.server_url, route_hash, surface_sel)
            trigger = page.locator(f'{surface_sel} [data-context-help-id="{help_id}"]')
            trigger.wait_for(state="visible")
            trigger.scroll_into_view_if_needed()
            trigger.click()

            popover = page.locator("aside.context-help-popover[role='dialog']")
            popover.wait_for(state="visible")
            box = popover.bounding_box()
            assert box is not None, f"[{label}] Missing bounding box for {help_id}"
            assert box["x"] >= 0, f"[{label}] {help_id} overflows left: x={box['x']}"
            assert box["y"] >= 0, f"[{label}] {help_id} overflows top: y={box['y']}"
            assert box["x"] + box["width"] <= width + 1, (
                f"[{label}] {help_id} overflows right: {box['x'] + box['width']} > {width}"
            )
            assert box["y"] + box["height"] <= height + 1, (
                f"[{label}] {help_id} overflows bottom: {box['y'] + box['height']} > {height}"
            )

            page.keyboard.press("Escape")
            popover.wait_for(state="detached")

        assert errors == [], f"[{label}] Unexpected page errors: {errors}"
    finally:
        context.close()


def test_p1_context_help_no_duplicates_after_rerender(ui_harness: UIHarness):
    """Re-rendering via refresh, mode/tab switches, scan switch, and route re-entry never duplicates triggers."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        # 1. Portal refresh
        _open_route(page, ui_harness.server_url, "#/portal", "#summarySurface")
        page.wait_for_selector('#summarySurface [data-context-help-id="portal.scan_id"]', state="visible")
        page.locator('#summarySurface button:has-text("更新")').click()
        page.wait_for_selector('#summarySurface [data-context-help-id="portal.scan_id"]', state="visible")
        for help_id in (
            "portal.scan_id",
            "portal.confirmed_vs_total_findings",
            "portal.latest_vs_history",
        ):
            assert page.locator(f'#summarySurface [data-context-help-id="{help_id}"]').count() == 1

        # 2. Setup mode & tab switching
        _open_route(page, ui_harness.server_url, "#/setup", "#setupSurface")
        page.wait_for_selector('#setupSurface [data-context-help-id="setup.scope_and_exclusions"]', state="visible")
        for mode in ("agent", "hybrid", "normal"):
            page.locator(f'.setup-mode-btn[data-mode="{mode}"]').click()
        for tab_id in ("auth", "advanced", "crawl"):
            page.locator(f"#setupTab-{tab_id}").click()
        for help_id in (
            "setup.scope_and_exclusions",
            "setup.auth_configured_vs_authenticated",
            "setup.concurrency_and_limits",
        ):
            assert page.locator(f'#setupSurface [data-context-help-id="{help_id}"]').count() == 1

        # 3. Crawl reload
        _open_route(page, ui_harness.server_url, "#/crawl", "#crawlSurface")
        page.wait_for_selector('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]', state="visible")
        page.locator('#crawlSurface button:has-text("更新")').click()
        page.wait_for_selector('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]', state="visible")
        assert page.locator('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]').count() == 1

        # 4. Traffic filter change & route re-entry
        _open_route(page, ui_harness.server_url, "#/traffic", "#trafficSurface")
        page.wait_for_selector('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]', state="visible")
        page.locator("#trafficSurface select.traffic-filter-select").first.select_option("get")
        page.locator("#trafficSurface select.traffic-filter-select").first.select_option("all")
        assert page.locator('#trafficSurface [data-context-help-id="traffic.empty_vs_failed_capture"]').count() == 1

        # 5. Route switch away and back for Agent Skills and Settings
        _open_route(page, ui_harness.server_url, "#/agent-skills", "#agentSkillsSurface")
        page.wait_for_selector('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]', state="visible")
        page.evaluate("() => { location.hash = '#/settings'; }")
        page.locator("#settingsSurface").wait_for(state="visible")
        page.wait_for_selector('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]', state="visible")
        page.evaluate("() => { location.hash = '#/agent-skills'; }")
        page.locator("#agentSkillsSurface").wait_for(state="visible")
        page.wait_for_selector('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]', state="visible")
        assert page.locator('#agentSkillsSurface [data-context-help-id="skills.available_enabled_executed"]').count() == 1

        page.evaluate("() => { location.hash = '#/settings'; }")
        page.locator("#settingsSurface").wait_for(state="visible")
        page.wait_for_selector('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]', state="visible")
        assert page.locator('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]').count() == 1

        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


def test_context_help_popover_repositions_on_scroll(ui_harness: UIHarness):
    """Scrolling #summarySurface while a popover is open repositions the popover near its trigger."""
    require_browser()
    page = ui_harness.new_page(width=1280, height=900)

    try:
        _open_route(page, ui_harness.server_url, "#/portal", "#summarySurface")
        trigger = page.locator('#summarySurface [data-context-help-id="portal.scan_id"]')
        trigger.wait_for(state="visible")
        trigger.click()

        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")

        before_trigger = trigger.bounding_box()
        before_popover = popover.bounding_box()
        assert before_trigger is not None and before_popover is not None

        scrolled = page.evaluate("""() => {
            const s = document.getElementById('summarySurface');
            if (!s) return 0;
            if (s.scrollHeight - s.clientHeight < 150) {
                const spacer = document.createElement('div');
                spacer.style.height = '600px';
                s.appendChild(spacer);
            }
            s.scrollTop = 100;
            return s.scrollTop;
        }""")
        assert scrolled >= 90, f"Expected #summarySurface to scroll, got scrollTop={scrolled}"
        page.wait_for_timeout(100)

        after_trigger = trigger.bounding_box()
        after_popover = popover.bounding_box()
        assert after_trigger is not None and after_popover is not None
        assert after_trigger["y"] < before_trigger["y"] - 70, "Expected trigger to move up on scroll"

        # Popover must track the scrolled trigger and remain adjacent
        assert abs(after_popover["y"] - before_popover["y"]) > 50, (
            f"Popover did not reposition on scroll: before={before_popover['y']}, after={after_popover['y']}"
        )
        gap_below = abs(after_popover["y"] - (after_trigger["y"] + after_trigger["height"]))
        gap_above = abs((after_popover["y"] + after_popover["height"]) - after_trigger["y"])
        assert min(gap_below, gap_above) <= 16, (
            f"Popover too far from trigger after scroll: trigger={after_trigger}, popover={after_popover}"
        )

        page.keyboard.press("Escape")
        popover.wait_for(state="detached")
        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


def test_context_help_popover_clickable_beside_not_applicable_field(ui_harness: UIHarness):
    """Opening a popover from a .not-applicable Setup field must stay above sibling fields and accept clicks."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        _open_route(page, ui_harness.server_url, "#/setup", "#setupSurface")
        # In normal mode, AI tab's exploration_only_profile sits in .setup-field.not-applicable (opacity: 0.6)
        page.locator("#setupTab-ai").click()
        panel = page.locator("#setupPanel-ai")
        panel.wait_for(state="visible")
        disclosure = panel.locator("details.setup-disclosure")
        if disclosure.get_attribute("open") is None:
            disclosure.locator("summary").click()

        trigger = panel.locator('button.context-help-trigger[data-context-help-for="setup.exploration_only_profile"]')
        trigger.wait_for(state="visible")
        trigger.scroll_into_view_if_needed()
        trigger.click()

        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")

        # Clicking inside the open popover must not be intercepted by sibling .not-applicable inputs
        # and must not close the popover.
        popover.locator("p").first.click(timeout=3000)
        assert popover.is_visible() is True

        popover.locator("button.context-help-close").click(timeout=3000)
        popover.wait_for(state="detached")
        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


def test_context_help_pinned_focuses_close_and_tab_returns_to_trigger(ui_harness: UIHarness):
    """Pinned popover moves focus to .context-help-close; Tab/Shift+Tab closes and restores focus to trigger; tooltip does not steal focus."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        _open_route(page, ui_harness.server_url, "#/settings", "#settingsSurface")
        trigger = page.locator('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]')
        trigger.wait_for(state="visible")
        trigger.scroll_into_view_if_needed()

        # 1. Focus opens tooltip without stealing focus from trigger
        trigger.focus()
        tooltip = page.locator("aside.context-help-popover[role='tooltip']")
        tooltip.wait_for(state="visible")
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.getAttribute('data-context-help-id') === 'settings.secret_scope_and_audit'"
        ) is True

        # 2. Enter pins dialog and moves focus directly to .context-help-close
        page.keyboard.press("Enter")
        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.classList.contains('context-help-close')"
        ) is True

        # 3. Tab from the close button closes the non-modal popover and restores focus to trigger
        page.keyboard.press("Tab")
        popover.wait_for(state="detached")
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.getAttribute('data-context-help-id') === 'settings.secret_scope_and_audit'"
        ) is True

        # 4. Click pins dialog -> focus on close button -> Shift+Tab closes and restores focus to trigger
        trigger.click()
        popover.wait_for(state="visible")
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.classList.contains('context-help-close')"
        ) is True
        page.keyboard.press("Shift+Tab")
        popover.wait_for(state="detached")
        assert page.evaluate(
            "() => document.activeElement && document.activeElement.getAttribute('data-context-help-id') === 'settings.secret_scope_and_audit'"
        ) is True

        # 5. Focusing again opens tooltip and blurring closes it
        page.evaluate("() => document.activeElement && document.activeElement.blur()")
        trigger.focus()
        tooltip.wait_for(state="visible")
        page.evaluate("() => document.activeElement && document.activeElement.blur()")
        tooltip.wait_for(state="detached")

        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


def test_context_help_popover_and_tooltip_close_on_route_change(ui_harness: UIHarness):
    """Switching routes closes any open pinned popover or hover tooltip so the next screen is unobstructed."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        # 1. Pinned popover open on Portal -> switch to Settings -> popover must be gone & Settings trigger clickable
        _open_route(page, ui_harness.server_url, "#/portal", "#summarySurface")
        portal_trigger = page.locator('#summarySurface [data-context-help-id="portal.scan_id"]')
        portal_trigger.wait_for(state="visible")
        portal_trigger.click()
        popover = page.locator("aside.context-help-popover[role='dialog']")
        popover.wait_for(state="visible")

        page.evaluate("() => { location.hash = '#/settings'; }")
        page.locator("#settingsSurface").wait_for(state="visible")
        assert page.locator("aside.context-help-popover").count() == 0

        settings_trigger = page.locator('#settingsSurface [data-context-help-id="settings.secret_scope_and_audit"]')
        settings_trigger.wait_for(state="visible")
        settings_trigger.scroll_into_view_if_needed()
        settings_trigger.click(timeout=3000)
        popover.wait_for(state="visible")
        page.keyboard.press("Escape")
        popover.wait_for(state="detached")

        # 2. Hover tooltip open on Portal -> switch to Crawl -> tooltip must be gone & Crawl trigger clickable
        page.evaluate("() => { location.hash = '#/portal'; }")
        page.locator("#summarySurface").wait_for(state="visible")
        portal_trigger.wait_for(state="visible")
        portal_trigger.hover()
        tooltip = page.locator("aside.context-help-popover[role='tooltip']")
        tooltip.wait_for(state="visible")

        page.evaluate("() => { location.hash = '#/crawl'; }")
        page.locator("#crawlSurface").wait_for(state="visible")
        assert page.locator("aside.context-help-popover").count() == 0

        crawl_trigger = page.locator('#crawlSurface [data-context-help-id="crawl.scope_and_auth_boundary"]')
        crawl_trigger.wait_for(state="visible")
        crawl_trigger.click(timeout=3000)
        popover.wait_for(state="visible")
        page.keyboard.press("Escape")
        popover.wait_for(state="detached")

        assert ui_harness.get_errors(page) == []
    finally:
        page.close()


