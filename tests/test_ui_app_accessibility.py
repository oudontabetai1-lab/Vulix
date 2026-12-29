"""Automated accessibility (a11y) checks for the main /app screens on isolated UI test harness.

Verifies:
1. Form control labels:
   - All <input>, <select>, <textarea> across screens have accessible labels
     (via associated <label for>, wrapping <label>, aria-label, aria-labelledby, or title).
2. Roles & Landmarks:
   - Core landmarks (banner, navigation, main, complementary/aside).
   - ARIA tablist patterns (tablist, tab, tabpanel, aria-selected, aria-controls, aria-labelledby).
   - Tree and list roles.
3. Keyboard reachability & order:
   - All interactive controls are reachable via keyboard (tabIndex >= 0).
   - Enter and Space keys trigger selection on custom list cards, tree items, and table rows.
4. Live updates & polite announcements:
   - aria-live and role="status" on live regions (scan context, status messages, count summaries).
5. No keyboard traps:
   - Sequential tab key navigation advances focus without trapping.
   - Escape key dismisses slide-out drawers and dialogs.
"""
from __future__ import annotations

from typing import Any
import pytest

from tests.ui_harness import (
    require_browser,
    STANDARD_VIEWPORTS,
    UIHarness,
    ui_harness,
)


@pytest.fixture
def a11y_harness(ui_harness: UIHarness) -> UIHarness:
    """UIHarness with comprehensive representative scans seeded."""
    ui_harness.seed_representative_scans()
    return ui_harness


def _audit_form_controls(page: Any, surface_name: str) -> list[str]:
    """Return list of unlabeled form controls found on the currently active surface."""
    return page.evaluate("""(name) => {
        const violations = [];
        const controls = Array.from(document.querySelectorAll('input:not([type="hidden"]), select, textarea'));

        for (const ctrl of controls) {
            // Check visibility (must be within an active/visible surface)
            if (ctrl.offsetParent === null && !ctrl.getClientRects().length) {
                continue; // hidden element
            }

            // Check for explicit or implicit accessible name
            const ariaLabel = ctrl.getAttribute('aria-label');
            const ariaLabelledby = ctrl.getAttribute('aria-labelledby');
            const title = ctrl.getAttribute('title');
            const id = ctrl.id;

            let hasLabel = false;
            if (ariaLabel && ariaLabel.trim().length > 0) hasLabel = true;
            if (ariaLabelledby && document.getElementById(ariaLabelledby)) hasLabel = true;
            if (title && title.trim().length > 0) hasLabel = true;

            if (id) {
                const labelFor = document.querySelector(`label[for="${id}"]`);
                if (labelFor && labelFor.textContent.trim().length > 0) hasLabel = true;
            }

            // Check wrapping label
            const parentLabel = ctrl.closest('label');
            if (parentLabel && parentLabel.textContent.trim().length > 0) hasLabel = true;

            if (!hasLabel) {
                violations.push(`${name} -> Unlabeled <${ctrl.tagName.toLowerCase()} id="${id || ''}" type="${ctrl.type || ''}" class="${ctrl.className || ''}">`);
            }
        }
        return violations;
    }""", surface_name)


def test_app_landmarks_and_roles(a11y_harness: UIHarness):
    """Verify landmarks (banner, navigation, main, aside) and setup tablist semantics."""
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        page.goto(f"{a11y_harness.server_url}/app#/portal")
        page.wait_for_selector("nav[aria-label]")

        # 1. Navigation landmark
        nav = page.get_by_role("navigation", name="Application", exact=True)
        assert nav.is_visible()
        assert nav.get_attribute("aria-label") == "Application"

        # 2. Main landmark
        main = page.locator("main")
        assert main.is_visible()

        # 3. Banner landmark
        banner = page.locator("header[role='banner']")
        assert banner.is_visible()

        # 4. Aside landmark
        aside = page.locator("aside")
        assert aside.is_visible()
        assert aside.get_attribute("aria-label") == "サイドバー"

        # 5. Live update region for scan context
        scan_ctx = page.locator("#scanContext")
        assert scan_ctx.get_attribute("aria-live") == "polite"

        # 6. Status message region
        msg = page.locator("#message")
        assert msg.get_attribute("role") == "status"

        # 7. Setup screen WAI-ARIA tablist semantics
        page.click('[data-route="setup"]')
        page.wait_for_selector("#setupSurface", state="visible")

        tablist = page.locator(".setup-tabs-bar")
        assert tablist.get_attribute("role") == "tablist"

        tabs = page.locator(".setup-tab")
        assert tabs.count() == 5
        for i in range(5):
            tab = tabs.nth(i)
            assert tab.get_attribute("role") == "tab"
            controls_id = tab.get_attribute("aria-controls")
            assert controls_id
            panel = page.locator(f"#{controls_id}")
            assert panel.get_attribute("role") == "tabpanel"
            assert panel.get_attribute("aria-labelledby") == tab.get_attribute("id")
        info_buttons = page.locator(".setup-check-info")
        assert info_buttons.count() > 0
        for button in info_buttons.all():
            assert (button.get_attribute("aria-label") or "").strip()
    finally:
        page.close()


def test_app_form_control_labels_across_all_screens(a11y_harness: UIHarness):
    """Verify all form controls on all 8 /app screens have accessible labels."""
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[1440])

    routes_to_check = [
        ("portal", "#summarySurface"),
        ("history", "#summarySurface"),
        ("audit", "#summarySurface"),
        ("setup", "#setupSurface"),
        ("crawl", "#crawlSurface"),
        ("findings", "#findingsSurface"),
        ("agent-skills", "#agentSkillsSurface"),
        ("settings", "#settingsSurface"),
    ]

    try:
        page.goto(f"{a11y_harness.server_url}/app")
        all_violations: list[str] = []

        for route_id, surface_selector in routes_to_check:
            page.click(f'[data-route="{route_id}"]')
            page.wait_for_selector(surface_selector, state="visible")
            page.wait_for_timeout(50)

            violations = _audit_form_controls(page, route_id)
            all_violations.extend(violations)

        assert not all_violations, f"Found unlabeled form controls:\n" + "\n".join(all_violations)
    finally:
        page.close()


def test_keyboard_reachability_and_activation(a11y_harness: UIHarness):
    """Verify interactive cards, table rows, and tree items are keyboard accessible and respond to Enter/Space."""
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        # 1. Findings list cards keyboard reachability & Enter selection
        page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_100000")
        page.wait_for_selector(".findings-list-card")

        cards = page.locator(".findings-list-card")
        assert cards.count() >= 2
        card0 = cards.nth(0)
        card1 = cards.nth(1)

        # Tabindex check
        assert int(card0.get_attribute("tabindex") or "-1") >= 0
        assert card0.get_attribute("role") == "button"

        # Focus second card and press Enter
        card1.focus()
        page.keyboard.press("Enter")
        page.wait_for_timeout(50)
        assert "active" in (card1.get_attribute("class") or "")
        assert card1.get_attribute("aria-selected") == "true"

        # 2. Crawl screen tree items & table rows keyboard accessibility
        page.goto(f"{a11y_harness.server_url}/app#/crawl?scan=20261026_100000")
        page.locator("#crawlSurface").wait_for(state="visible")

        # Explorer tree keyboard navigation
        page.locator("button[data-mode='explorer']").click()
        page.wait_for_selector(".crawl-tree-row")
        tree_row = page.locator(".crawl-tree-row").first
        assert int(tree_row.get_attribute("tabindex") or "-1") >= 0
        assert tree_row.get_attribute("role") == "treeitem"

        tree_row.focus()
        page.keyboard.press("Enter")
        page.wait_for_selector(".crawl-explorer-detail")
        assert "selected" in (tree_row.get_attribute("class") or "")

        # List mode table rows keyboard navigation
        page.locator("button[data-mode='list']").click()
        page.wait_for_selector(".crawl-list-surface table tbody tr")

        rows = page.locator(".crawl-list-surface table tbody tr")
        assert rows.count() > 0
        tab_stop_rows = page.locator('.crawl-list-surface table tbody tr[tabindex="0"]')
        assert tab_stop_rows.count() == 1
        active_row = tab_stop_rows.first
        assert active_row.get_attribute("role") == "button"

        # Press Enter to open drawer
        active_row.focus()
        page.keyboard.press("Enter")
        page.wait_for_timeout(50)

        drawer = page.locator(".crawl-detail-drawer")
        assert drawer.is_visible()

        # Escape key dismisses the drawer (no keyboard trap)
        page.keyboard.press("Escape")
        page.wait_for_timeout(50)
        assert not drawer.is_visible()
    finally:
        page.close()


def test_no_keyboard_traps_on_navigation(a11y_harness: UIHarness):
    """Verify sequential Tab key navigation advances focus continuously without keyboard traps."""
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_selector("#setupSurface", state="visible")

        # Start tabbing from brand / top nav
        page.locator('[data-route="portal"]').focus()

        visited_tags: list[str] = []
        for _ in range(15):
            page.keyboard.press("Tab")
            focused_tag = page.evaluate("() => String(Array.from(document.querySelectorAll('*')).indexOf(document.activeElement))")
            visited_tags.append(focused_tag)

        # Check that focus moved through multiple distinct elements (not trapped in one element)
        unique_visited = set(visited_tags)
        assert len(unique_visited) >= 5, f"Focus trapped or did not advance: {visited_tags}"
    finally:
        page.close()


def test_setup_check_help_button_is_independent_and_keyboard_dismissible(a11y_harness: UIHarness):
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    try:
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_selector("#setupChecks .setup-check-info", state="attached")
        page.locator(".setup-tab").filter(has_text="検査項目").click()
        info = page.locator('#setupChecks [data-check-id="sqli"] .setup-check-info')
        checkbox = page.locator('#setupChecks input[data-check="sqli"]')
        before = checkbox.is_checked()
        info.focus()
        page.keyboard.press("Enter")
        assert checkbox.is_checked() == before
        dialog = page.get_by_role("dialog")
        assert dialog.is_visible()
        assert dialog.get_attribute("aria-labelledby")
        assert dialog.locator(":focus").count() == 1
        assert dialog.locator("h3").inner_text()
        page.keyboard.press("Escape")
        assert page.locator(".setup-check-popover").count() == 0
        assert info.evaluate("el => el === document.activeElement")
        page.keyboard.press("Space")
        assert page.get_by_role("dialog").is_visible()
        assert checkbox.is_checked() == before
        page.keyboard.press("Escape")
        assert page.locator(".setup-check-popover").count() == 0
        assert info.evaluate("el => el === document.activeElement")

        checkbox.evaluate("el => { el.disabled = true; }")
        info.click()
        assert page.get_by_role("dialog").is_visible()
        assert page.get_by_role("dialog").locator("p").count() >= 1
        rect = page.get_by_role("dialog").evaluate("el => el.getBoundingClientRect().toJSON()")
        assert rect["left"] >= 0 and rect["right"] <= 768
        assert rect["top"] >= 0 and rect["bottom"] <= page.evaluate("() => window.innerHeight")
    finally:
        page.close()


def test_setup_check_catalog_missing_entry_and_failed_fetch_fallback(a11y_harness: UIHarness):
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    page.route(
        "**/api/v1/check-catalog*",
        lambda route: route.fulfill(
            status=200,
            content_type="application/json",
            body='{"catalog_version":"1.0.0","lang":"ja","checks":{"sqli":{"title":"SQL injection"}}}',
        ),
    )
    try:
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_selector("#setupChecks input[data-check='stored_xss']", state="attached")
        page.locator(".setup-tab").filter(has_text="検査項目").click()
        checkbox = page.locator('#setupChecks input[data-check="stored_xss"]')
        page.locator('#setupChecks [data-check-id="stored_xss"] .setup-check-info').click()
        dialog = page.get_by_role("dialog")
        assert dialog.locator("h3").inner_text() == "stored_xss"
        assert dialog.locator("p").inner_text() == "説明準備中"
        assert checkbox.is_checked() is False
        page.keyboard.press("Escape")
        checkbox.check()
        assert checkbox.is_checked()
    finally:
        page.close()

    failed_page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    failed_page.route(
        "**/api/v1/check-catalog*",
        lambda route: route.fulfill(status=500, body="catalog unavailable"),
    )
    try:
        failed_page.goto(f"{a11y_harness.server_url}/app#/setup")
        failed_page.wait_for_selector("#setupChecks input[data-check='sqli']", state="attached")
        failed_page.locator(".setup-tab").filter(has_text="検査項目").click()
        checkbox = failed_page.locator('#setupChecks input[data-check="sqli"]')
        checkbox.uncheck()
        assert not checkbox.is_checked()
        failed_page.locator('#setupChecks [data-check-id="sqli"] .setup-check-info').click()
        dialog = failed_page.get_by_role("dialog")
        assert dialog.locator("h3").inner_text() == "sqli"
        assert dialog.locator("p").inner_text() == "説明準備中"
    finally:
        failed_page.close()

    invalid_page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    invalid_page.route(
        "**/api/v1/check-catalog*",
        lambda route: route.fulfill(status=200, content_type="application/json", body="invalid json"),
    )
    try:
        invalid_page.goto(f"{a11y_harness.server_url}/app#/setup")
        invalid_page.wait_for_selector("#setupChecks input[data-check='sqli']", state="attached")
        invalid_page.locator(".setup-tab").filter(has_text="検査項目").click()
        invalid_page.locator('#setupChecks [data-check-id="sqli"] .setup-check-info').click()
        assert invalid_page.get_by_role("dialog").locator("p").inner_text() == "説明準備中"
    finally:
        invalid_page.close()


@pytest.mark.parametrize("catalog_version", ["1.0.0", "missing", None, "2.0.0"])
def test_shared_check_catalog_version_boundary_in_setup_and_findings(
    a11y_harness: UIHarness, catalog_version: str | None,
):
    require_browser()
    expected = {}

    def catalog_response(route):
        response = route.fetch()
        data = response.json()
        expected.update(data)
        if catalog_version == "missing":
            data.pop("catalog_version", None)
        elif catalog_version != "1.0.0":
            data["catalog_version"] = catalog_version
        route.fulfill(response=response, json=data)

    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    page.route("**/api/v1/check-catalog*", catalog_response)
    try:
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_selector("#setupChecks input[data-check='sqli']", state="attached")
        page.locator(".setup-tab").filter(has_text="検査項目").click()
        checkbox = page.locator('#setupChecks input[data-check="sqli"]')
        checked = checkbox.is_checked()
        page.locator('#setupChecks [data-check-id="sqli"] .setup-check-info').click()
        dialog = page.get_by_role("dialog")
        if catalog_version == "1.0.0":
            assert dialog.locator("p").nth(0).inner_text() == expected["checks"]["sqli"]["what_is_tested"]
        else:
            assert dialog.locator("p").inner_text() == "説明準備中"
        assert checkbox.is_checked() is checked
    finally:
        page.close()

    findings_page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    findings_page.route("**/api/v1/check-catalog*", catalog_response)

    def use_known_finding_check(route):
        response = route.fetch()
        data = response.json()
        if data.get("findings"):
            data["findings"][0]["check_type"] = "sqli"
        route.fulfill(response=response, json=data)

    findings_page.route("**/api/v1/scans/*/findings", use_known_finding_check)
    try:
        findings_page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_100000")
        findings_page.wait_for_selector(".findings-evidence-wrap")
        evidence = findings_page.locator(".findings-evidence-wrap").inner_text()
        badges = findings_page.locator(".findings-badges-row").inner_text()
        confidence = findings_page.locator(".findings-meta-table-wrap tr").filter(has_text="Confidence").inner_text()
        findings_page.locator(".findings-meta-table-wrap tr").filter(has_text="Check Type").locator(".setup-check-info").click()
        dialog = findings_page.get_by_role("dialog")
        if catalog_version == "1.0.0":
            assert dialog.locator("p").nth(0).inner_text() == expected["checks"]["sqli"]["what_is_tested"]
        else:
            assert dialog.locator("p").inner_text() == "説明準備中"
        assert findings_page.locator(".findings-evidence-wrap").inner_text() == evidence
        assert findings_page.locator(".findings-meta-table-wrap tr").filter(has_text="Confidence").inner_text() == confidence
        assert findings_page.locator(".findings-badges-row").inner_text() == badges
    finally:
        findings_page.close()


def test_check_help_popover_references_rendering(a11y_harness: UIHarness):
    """Verify structured catalog references render correctly in Check Help popover.

    Tests:
    - https:// URLs are rendered as links with rel="noopener noreferrer" and target="_blank"
    - data-check-help-section="references" is present when references exist
    - Non-HTTPS URLs (javascript:, http:) are rejected and never rendered as links
    """
    require_browser()

    # Catalog data with structured references for sqli check
    sqli_with_refs = {
        "catalog_version": "1.0.0",
        "lang": "en",
        "checks": {
            "sqli": {
                "title": "SQL injection",
                "what_is_tested": "Testing SQL injection",
                "short_description": "SQL injection vulnerability",
                "risk_if_vulnerable": "Data exfiltration",
                "verification_overview": "Check for unsanitized input",
                "remediation_overview": "Use parameterized queries",
                "limitations": "May miss complex injection",
                "references": [
                    {"kind": "CWE", "id": "89.html", "url": "https://cwe.mitre.org/data/definitions/89.html"},
                    {"kind": "OTHER", "id": "bad-ref", "url": "javascript:alert(1)"},
                    {"kind": "OTHER", "id": "http-ref", "url": "http://example.com"},
                ],
            }
        },
    }

    # --- Setup popover test ---
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])

    def setup_catalog_response(route):
        route.fulfill(json=sqli_with_refs)

    page.route("**/api/v1/check-catalog*", setup_catalog_response)

    try:
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_selector("#setupChecks input[data-check='sqli']", state="attached")
        page.locator(".setup-tab").filter(has_text="検査項目").click()
        checkbox = page.locator('#setupChecks input[data-check="sqli"]')
        checked = checkbox.is_checked()
        page.locator('#setupChecks [data-check-id="sqli"] .setup-check-info').click()
        dialog = page.get_by_role("dialog")

        # Verify popover title
        assert dialog.locator("h3").inner_text() == "SQL injection"

        # Verify references section is rendered
        ref_section = dialog.locator("[data-check-help-section='references']")
        assert ref_section.count() == 1, "References section should be present"

        # Verify the references list exists
        ref_list = ref_section.locator("[data-check-help-references='true']")
        assert ref_list.count() == 1, "References list should be present"

        # Verify link has proper rel and target attributes
        # normalizeReferences filters to only https:// URLs, so javascript: and http:// are rejected
        links = ref_list.locator("a.check-help-reference-link")
        assert links.count() == 1, f"Expected 1 reference link (https only), got {links.count()}"

        # The single visible link should be the CWE reference with https://
        link = links.first
        assert link.get_attribute("rel") == "noopener noreferrer"
        assert link.get_attribute("target") == "_blank"
        assert link.get_attribute("href") == "https://cwe.mitre.org/data/definitions/89.html"
        link_text = link.inner_text()
        assert "89.html" in link_text, f"Link text should contain '89.html', got '{link_text}'"

    finally:
        page.close()

    # --- Findings popover test ---
    findings_page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])

    def findings_catalog_response(route):
        route.fulfill(json=sqli_with_refs)

    findings_page.route("**/api/v1/check-catalog*", findings_catalog_response)

    def use_known_finding_check(route):
        response = route.fetch()
        data = response.json()
        if data.get("findings"):
            data["findings"][0]["check_type"] = "sqli"
        route.fulfill(response=response, json=data)

    findings_page.route(
        "**/api/v1/scans/*/findings",
        use_known_finding_check,
    )

    try:
        findings_page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_100000")
        findings_page.wait_for_selector(".findings-evidence-wrap")
        findings_page.locator(".findings-meta-table-wrap tr").filter(has_text="Check Type").locator(
            ".setup-check-info"
        ).click()
        dialog = findings_page.get_by_role("dialog")

        # Verify references section is rendered in findings popover
        ref_section = dialog.locator("[data-check-help-section='references']")
        assert ref_section.count() == 1, "References section should be present in findings popover"

        # Verify the references list exists
        ref_list = ref_section.locator("[data-check-help-references='true']")
        assert ref_list.count() == 1, "References list should be present in findings popover"

        # Verify link has proper rel and target attributes
        links = ref_list.locator("a.check-help-reference-link")
        assert links.count() == 1, f"Expected 1 reference link in findings, got {links.count()}"

        # Verify the link attributes
        link = links.first
        assert link.get_attribute("rel") == "noopener noreferrer"
        assert link.get_attribute("target") == "_blank"
        assert link.get_attribute("href") == "https://cwe.mitre.org/data/definitions/89.html"

        # Verify link text contains the CWE id
        link_text = link.inner_text()
        assert "89.html" in link_text, f"Link text should contain '89.html', got '{link_text}'"

    finally:
        findings_page.close()


def test_findings_check_help_fallback_and_preserves_evidence(a11y_harness: UIHarness):
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    page.route("**/api/v1/check-catalog*", lambda route: route.fulfill(status=500, body="catalog unavailable"))

    def add_unknown_check(route):
        response = route.fetch()
        data = response.json()
        findings = data.get("findings") or []
        if findings:
            findings[0]["check_type"] = "xss_subtype"
        route.fulfill(response=response, json=data)

    page.route("**/api/v1/scans/*/findings", add_unknown_check)
    try:
        page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_100000")
        page.wait_for_selector(".findings-evidence-wrap")
        check_row = page.locator(".findings-meta-table-wrap tr").filter(has_text="Check Type")
        evidence = page.locator(".findings-evidence-wrap").inner_text()
        assert "Reflected parameter in HTML without sanitization" in evidence
        info = check_row.locator(".setup-check-info")
        info.click()
        dialog = page.get_by_role("dialog")
        assert dialog.locator("h3").inner_text() == "xss_subtype"
        assert dialog.locator("p").inner_text() == "説明準備中"
        assert page.locator(".findings-evidence-wrap").inner_text() == evidence
        page.keyboard.press("Escape")
        assert page.locator(".setup-check-popover").count() == 0
        assert info.evaluate("el => el === document.activeElement")
    finally:
        page.close()

    invalid_page = a11y_harness.new_page(**STANDARD_VIEWPORTS[768])
    invalid_page.route(
        "**/api/v1/check-catalog*",
        lambda route: route.fulfill(status=200, content_type="application/json", body="invalid json"),
    )
    try:
        invalid_page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_100000")
        invalid_page.wait_for_selector(".findings-evidence-wrap")
        invalid_page.locator(".findings-meta-table-wrap tr").filter(has_text="Check Type").locator(".setup-check-info").click()
        assert invalid_page.get_by_role("dialog").locator("p").inner_text() == "説明準備中"
    finally:
        invalid_page.close()


def test_app_state_gate_status_and_reasons_accessible(a11y_harness: UIHarness):
    """Verify state gate badges, live announcement regions, and filter controls are keyboard accessible and labeled."""
    require_browser()

    for width in (768, 1280):
        preset = STANDARD_VIEWPORTS[width]
        page = a11y_harness.new_page(**preset)

        try:
            # 1. Live status regions in main application shell
            page.goto(f"{a11y_harness.server_url}/app#/portal", wait_until="domcontentloaded")
            page.locator("#summarySurface").wait_for(state="visible")

            assert page.locator("#scanContext").get_attribute("aria-live") == "polite"
            assert page.locator("#message").get_attribute("role") == "status"

            # 2. Findings screen: Form control labels and live status
            page.goto(f"{a11y_harness.server_url}/app#/findings?scan=20261026_102000", wait_until="domcontentloaded")
            page.locator("#findingsSurface").wait_for(state="visible")
            page.wait_for_function("() => document.querySelectorAll('#findingsListContent .findings-list-card').length >= 1")

            assert page.locator("#surface").get_attribute("aria-live") == "polite"
            assert page.locator("#findingsCountSummary").get_attribute("aria-live") == "polite"
            assert "ui-status" in (page.locator("#findingsListStatus").get_attribute("class") or "")

            # Audit all form controls (scan select, severity, type, verification, provenance, search)
            violations = _audit_form_controls(page, f"Findings Surface ({width}px)")
            assert not violations, f"Accessibility violations on form controls: {violations}"

            # 3. Provenance and verification badges must contain text (color + text, never color-alone)
            card = page.locator("#findingsListContent .findings-list-card").filter(has_text="SQLI")
            card.click()
            page.wait_for_selector("#findingsDetailContent .provenance-badge")

            prov_badge = page.locator("#findingsDetailContent .provenance-badge")
            assert len(prov_badge.inner_text().strip()) > 0
            assert "Agent" in prov_badge.inner_text()

            verify_badge = page.locator("#findingsDetailContent .verify-badge")
            assert len(verify_badge.inner_text().strip()) > 0
            assert "assumed" in verify_badge.inner_text().lower()

            # 4. Keyboard reachability: Tab into filters and select options via keyboard
            filter_prov = page.locator("#filterProvenance")
            filter_prov.focus()
            a11y_harness.assert_focus_visible(page, "#filterProvenance")

            # 5. Crawl completeness badge text (color + text invariant)
            page.goto(f"{a11y_harness.server_url}/app#/crawl?scan=20261026_103000", wait_until="domcontentloaded")
            page.locator("#crawlSurface").wait_for(state="visible")
            # バッジは「読み込み中...」で先に出るので、確定した文言を待つ
            page.wait_for_selector(".crawl-badge:has-text('一部のみ')")

            crawl_badge = page.locator(".crawl-badge")
            assert len(crawl_badge.inner_text().strip()) > 0
            assert "一部のみ" in crawl_badge.inner_text()

            a11y_harness.assert_no_horizontal_overflow(page, max_allowed=width + 1)
            a11y_harness.assert_no_errors(page)
        finally:
            page.close()


def test_phase_control_fields_are_labeled_and_keyboard_operable(a11y_harness: UIHarness):
    """実行の深さと操作の欄は開始の入口が閉じている間は出ないので、module を直接置いて確かめる。"""
    require_browser()
    page = a11y_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        page.route("**/api/v1/scan/check", lambda route: route.fulfill(
            json={"read_targets": ["http://127.0.0.1/"], "read_approval": "token"}))
        page.goto(f"{a11y_harness.server_url}/app#/setup")
        page.wait_for_function("window.VulixPhaseControls")
        page.evaluate("""() => {
            const api = window.VulixPhaseControls;
            const start = api.createStartSection({ document, onChange() {}, onAccepted() {},
                capability: { depths: ['quick', 'full'], phases: ['prepare', 'discover', 'explore', 'validate', 'finalize'],
                    boundary_phases: ['discover'], start_phases: ['prepare'], confirm_phases: ['discover'],
                    finite_checks: ['security_headers'] },
                getPayload: () => ({ url: 'http://127.0.0.1/', checks: ['security_headers'], llm: 'none' }) });
            start.element.addEventListener('change', start.refresh);
            const panel = api.createMonitorPanel(document, () => 's');
            document.body.prepend(start.element, panel.element);
            panel.show({ identity: { scan_id: 's', run_id: 'r' }, live: true, depth: 'full', status: 'waiting_for_human',
                boundaries: {}, visits: {}, budget: {},
                commands: ['pause', 'resume', 'stop_at_safe_boundary', 'finish_current_phase_then_boundary', 'cancel',
                    'continue_with_depth:full'],
                confirmation: { from_phase: 'discover', to_phase: 'explore', visit_number: 1, pages: 1, remaining_seconds: 60 } });
        }""")
        page.locator("#cfgExecDepth").select_option("quick")
        for key in ("target_requests", "active_seconds", "work_steps", "concurrency"):
            page.locator(f"#cfgExecMax-{key}").fill("3")
        # キーボードだけで読み取り先を出して承認する。
        page.locator("#cfgExecPreview").press("Enter")
        page.locator("#cfgExecApprove").wait_for()
        page.locator("#cfgExecApprove").press("Space")
        assert page.locator("#cfgExecApprove").is_checked()

        assert _audit_form_controls(page, "phase-controls") == []
        expected = page.evaluate("""() => [...document.querySelectorAll(
            ':is(#setupExecution, #phaseControlsPanel) :is(select, input, button)')]
            .filter((node) => node.getClientRects().length).map((node) => [node.id, node.tabIndex,
                (node.closest('label')?.textContent || node.textContent).trim()])""")
        assert {"cfgExecDepth", "cfgExecApprove", "phaseCmd-confirm_boundary", "phaseCmd-cancel"} <= {i for i, _, _ in expected}
        assert all(identifier and tab >= 0 and name for identifier, tab, name in expected)
        page.locator("#cfgExecDepth").focus()
        visited = set()
        for _ in range(len(expected) + 5):
            visited.add(page.evaluate("document.activeElement.id"))
            page.keyboard.press("Tab")
        assert {identifier for identifier, _, _ in expected} <= visited
    finally:
        page.close()
