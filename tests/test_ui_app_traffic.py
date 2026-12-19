"""Tests for /app Traffic view, pure JS helpers, action capability gating,
and browser UI interactions via ui_harness.

Verifies:
1. Pure function tests (via Node):
   - Action resolution gates replay, mutation, and proxy as disabled with 'not available in this version'.
   - Action resolution enables open_in_browser when URL is valid and declared available.
   - Cross-link building to Crawl and Findings.
   - Display redaction helpers mask secrets and userinfo.
   - Traffic filtering and count summary calculations.
2. Browser UI interaction tests (via ui_harness; skips cleanly without Chromium):
   - Traffic view mounts and sets active rail button.
   - Entries from http_requests.jsonl are listed in the table.
   - Selecting a row opens detail panel with redacted metadata and parsed input points.
   - Action buttons for replay, mutate, proxy are visibly disabled with 'not available in this version'.
   - Open-in-browser is enabled with valid URL.
   - Honest status: absent log displays explicit unavailable state with reason (never fake empty success).
   - Sentinel secret non-leak: dummy secret in log does NOT appear in rendered DOM text, URL hash, or storage.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import pytest

from tests.ui_harness import (
    UIHarness,
    require_browser,
    STANDARD_VIEWPORTS,
    ui_harness,
)

ROOT = Path(__file__).resolve().parents[1]
TRAFFIC_MODULE_JS = ROOT / "templates" / "ui" / "traffic-module.js"

SENTINEL_TRAFFIC_TOKEN = "SENTINEL_DUMMY_TOKEN_TRAFFIC_VIEW_77777"
SENTINEL_TRAFFIC_SECRET = "SENTINEL_DUMMY_SECRET_TRAFFIC_VIEW_88888"


def _run_node(script: str) -> dict:
    """Run JS script passed via stdin to Node.js and return parsed JSON."""
    proc = subprocess.run(
        ["node", "-"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(proc.stdout)


def test_traffic_module_pure_action_resolution():
    """Verify action entry points gate replay/mutation/proxy as unavailable."""
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');

    const entryValid = {{
      id: 'req_01',
      url: 'https://example.com/api/test?q=1',
      method: 'GET',
    }};

    // Backend manifest without replay/mutation/proxy capabilities
    const mockManifest = {{
      schema_version: '1.0.0',
      capabilities: {{
        traffic: true,
        open_browser: true,
      }},
    }};

    const actions = trafficMod.resolveTrafficActions(entryValid, {{ manifest: mockManifest }});

    console.log(JSON.stringify({{ actions }}));
    """
    res = _run_node(script)
    actions = {a["id"]: a for a in res["actions"]}

    assert actions["open_in_browser"]["enabled"] is True
    assert actions["open_in_browser"]["url"] == "https://example.com/api/test?q=1"

    # Replay is disabled with explicit reason
    assert actions["replay"]["enabled"] is False
    assert "not available in this version" in actions["replay"]["reason"]

    # Mutate is disabled with explicit reason
    assert actions["mutate"]["enabled"] is False
    assert "not available in this version" in actions["mutate"]["reason"]

    # Send-to-proxy is disabled with explicit reason
    assert actions["send_to_proxy"]["enabled"] is False
    assert "not available in this version" in actions["send_to_proxy"]["reason"]


def test_traffic_module_no_data_export_api():
    """Verify traffic module API exposes only expected view/filter helpers and NO data export/download functions."""
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');
    const keys = Object.keys(trafficMod);
    const functionKeys = keys.filter(k => typeof trafficMod[k] === 'function');
    console.log(JSON.stringify({{ keys, functionKeys }}));
    """
    res = _run_node(script)
    expected_exports = {
        "escapeHtml",
        "redactDisplayUrl",
        "redactDisplayText",
        "formatBytes",
        "buildTrafficHash",
        "buildCrawlLink",
        "buildFindingsLink",
        "formatFindingsCount",
        "resolveTrafficActions",
        "renderTrafficEntryViewer",
        "renderTrafficDetailBody",
        "filterTraffic",
        "computeTrafficCounts",
        "renderTrafficView",
        "createTrafficModule",
    }
    assert set(res["keys"]) == expected_exports

    # Confirm absence of any data export/download functions or action emission
    export_or_download_keys = [
        k for k in res["keys"]
        if any(term in k.lower() for term in ("download", "exportdata", "dumptraffic", "emittraffic", "savetraffic"))
    ]
    assert export_or_download_keys == []


def test_traffic_module_pure_redaction_and_links():
    """Verify display redaction masks secrets and cross-links build valid hashes."""
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');

    const secretUrl = 'https://admin:{SENTINEL_TRAFFIC_SECRET}@example.com/api?token={SENTINEL_TRAFFIC_TOKEN}&safe=ok';
    const redactedUrl = trafficMod.redactDisplayUrl(secretUrl);

    const crawlLink = trafficMod.buildCrawlLink('scan_01', 'https://example.com/page');
    const findingsLink = trafficMod.buildFindingsLink('scan_01', 'https://example.com/page');
    const hash = trafficMod.buildTrafficHash('scan_01', 'req_05', {{ method: 'post', status: '2xx', search: 'login' }});

    console.log(JSON.stringify({{
      redactedUrl,
      crawlLink,
      findingsLink,
      hash,
    }}));
    """
    res = _run_node(script)

    assert SENTINEL_TRAFFIC_TOKEN not in res["redactedUrl"]
    assert SENTINEL_TRAFFIC_SECRET not in res["redactedUrl"]
    assert "<redacted>" in res["redactedUrl"]
    assert "safe=ok" in res["redactedUrl"]

    assert res["crawlLink"] == "#/crawl?scan=scan_01&url=https%3A%2F%2Fexample.com%2Fpage"
    assert res["findingsLink"] == "#/findings?scan=scan_01&url=https%3A%2F%2Fexample.com%2Fpage"
    assert "scan=scan_01" in res["hash"]
    assert "entry=req_05" in res["hash"]
    assert "method=post" in res["hash"]
    assert "status=2xx" in res["hash"]
    # Free-text search must never leak into the URL hash
    assert "search=" not in res["hash"]
    assert "login" not in res["hash"]


def test_traffic_module_pure_findings_count_honest_status():
    """Verify that unloaded, unavailable, or failed findings render as unknown (never 0 by default).
    Only show a real 0 when the Findings response actually loaded and returned zero.
    """
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');

    // 1. Unloaded (null)
    const cNull = trafficMod.formatFindingsCount(null, 'https://example.com/page');

    // 2. Unavailable / failed (non-object or undefined)
    const cUndefined = trafficMod.formatFindingsCount(undefined, 'https://example.com/page');
    const cFailedString = trafficMod.formatFindingsCount('error', 'https://example.com/page');

    // 3. Loaded zero (empty map, findings loaded with 0 items)
    const cZero = trafficMod.formatFindingsCount({{}}, 'https://example.com/page');

    // 4. Loaded with matching findings
    const cPositive = trafficMod.formatFindingsCount({{ 'https://example.com/page': 3 }}, 'https://example.com/page');

    // 5. Loaded with findings for other URLs but 0 for this URL
    const cOther = trafficMod.formatFindingsCount({{ 'https://example.com/other': 2 }}, 'https://example.com/page');

    console.log(JSON.stringify({{
      cNull,
      cUndefined,
      cFailedString,
      cZero,
      cPositive,
      cOther,
    }}));
    """
    res = _run_node(script)

    # Unloaded: unknown, not 0
    assert res["cNull"]["isUnknown"] is True
    assert res["cNull"]["loaded"] is False
    assert res["cNull"]["count"] is None
    assert "unknown" in res["cNull"]["text"].lower() or "未読込" in res["cNull"]["text"]
    assert "0" not in res["cNull"]["text"]

    # Unavailable / failed: unknown, not 0
    assert res["cUndefined"]["isUnknown"] is True
    assert res["cUndefined"]["loaded"] is False
    assert res["cUndefined"]["count"] is None
    assert "unknown" in res["cUndefined"]["text"].lower() or "未読込" in res["cUndefined"]["text"]
    assert "0" not in res["cUndefined"]["text"]

    assert res["cFailedString"]["isUnknown"] is True
    assert res["cFailedString"]["loaded"] is False
    assert res["cFailedString"]["count"] is None

    # Loaded zero: real 0
    assert res["cZero"]["isUnknown"] is False
    assert res["cZero"]["loaded"] is True
    assert res["cZero"]["count"] == 0
    assert "0 件" in res["cZero"]["text"]

    # Positive count
    assert res["cPositive"]["isUnknown"] is False
    assert res["cPositive"]["loaded"] is True
    assert res["cPositive"]["count"] == 3
    assert "3 件" in res["cPositive"]["text"]

    # Zero for this URL when findings loaded
    assert res["cOther"]["isUnknown"] is False
    assert res["cOther"]["loaded"] is True
    assert res["cOther"]["count"] == 0
    assert "0 件" in res["cOther"]["text"]


def test_traffic_hash_excludes_free_text_secrets():
    """Assert buildTrafficHash never contains free-text search or url filter values.
    Only non-free-text facets (scan, entry, method, status, source, type) are persisted.
    """
    dummy_secret = "SENTINEL_DUMMY_SEARCH_SECRET_XYZ123"
    dummy_url_secret = "https://admin:SECRET_PASS@example.com/secret/path"
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');

    const hash = trafficMod.buildTrafficHash('scan_test', 'entry_test', {{
      method: 'post',
      status: '2xx',
      source: 'scanner',
      type: 'json',
      search: '{dummy_secret}',
      url: '{dummy_url_secret}',
    }});

    console.log(JSON.stringify({{ hash }}));
    """
    res = _run_node(script)
    hash_str = res["hash"]

    # Allowed facets are present
    assert "scan=scan_test" in hash_str
    assert "entry=entry_test" in hash_str
    assert "method=post" in hash_str
    assert "status=2xx" in hash_str
    assert "source=scanner" in hash_str
    assert "type=json" in hash_str

    # Free-text search and url values must NOT be in the hash
    assert dummy_secret not in hash_str
    assert "SECRET_PASS" not in hash_str
    assert "search=" not in hash_str
    assert "url=" not in hash_str


def test_traffic_module_pure_filtering():
    """Verify in-memory filtering by method, status, source, and search."""
    script = f"""
    const trafficMod = require('{TRAFFIC_MODULE_JS}');

    const entries = [
      {{ id: '1', method: 'GET', status: 200, source: 'browser', url: 'https://example.com/home', input_point_kinds: {{ query: false }} }},
      {{ id: '2', method: 'POST', status: 302, source: 'scanner', url: 'https://example.com/login', post_data_preview: 'user=admin', input_point_kinds: {{ form: true }} }},
      {{ id: '3', method: 'GET', status: 404, source: 'browser', url: 'https://example.com/missing', input_point_kinds: {{ query: true }} }},
      {{ id: '4', method: 'POST', status: 500, source: 'scanner', url: 'https://example.com/api', post_data_preview: '{{"action": "test"}}', input_point_kinds: {{ json: true }} }},
    ];

    const fMethod = trafficMod.filterTraffic(entries, {{ method: 'post' }});
    const fStatus = trafficMod.filterTraffic(entries, {{ status: '2xx' }});
    const fSource = trafficMod.filterTraffic(entries, {{ source: 'scanner' }});
    const fType = trafficMod.filterTraffic(entries, {{ type: 'json' }});
    const fSearch = trafficMod.filterTraffic(entries, {{ search: 'missing' }});

    console.log(JSON.stringify({{
      fMethodIds: fMethod.map(e => e.id),
      fStatusIds: fStatus.map(e => e.id),
      fSourceIds: fSource.map(e => e.id),
      fTypeIds: fType.map(e => e.id),
      fSearchIds: fSearch.map(e => e.id),
    }}));
    """
    res = _run_node(script)

    assert res["fMethodIds"] == ["2", "4"]
    assert res["fStatusIds"] == ["1"]
    assert res["fSourceIds"] == ["2", "4"]
    assert res["fTypeIds"] == ["4"]
    assert res["fSearchIds"] == ["3"]


def test_browser_traffic_view_mount_list_and_gating(ui_harness: UIHarness):
    """Browser test: Traffic view mounts, lists entries, gates replay, and shows unavailable state."""
    require_browser()

    # 1. Seed two scans: one with valid traffic audit log, one without
    scan_with_traffic = "scan_traffic_ok"
    d_ok = ui_harness.output_dir / scan_with_traffic
    d_ok.mkdir(parents=True, exist_ok=True)
    (d_ok / "report.html").write_text("<html><body>Scan with traffic</body></html>", encoding="utf-8")
    (d_ok / "scan_config.json").write_text(json.dumps({"config": {"url": "http://example.local"}}), encoding="utf-8")
    (d_ok / "evidence.json").write_text(json.dumps({"status": "done", "target": "http://example.local", "findings": []}), encoding="utf-8")

    traffic_entries = [
        {
            "id": "req_101",
            "method": "GET",
            "url": f"http://admin:{SENTINEL_TRAFFIC_SECRET}@example.local/items?token={SENTINEL_TRAFFIC_TOKEN}&cat=electronics",
            "request_headers": {
                "Authorization": f"Bearer {SENTINEL_TRAFFIC_SECRET}",
                "User-Agent": "Vulix-Audit",
            },
            "status": 200,
            "ts": 1700000010.0,
        },
        {
            "id": "req_102",
            "method": "POST",
            "url": "http://example.local/login",
            "request_headers": {
                "Content-Type": "application/x-www-form-urlencoded",
            },
            "post_data": f"user=alice&password={SENTINEL_TRAFFIC_SECRET}",
            "status": 302,
            "ts": 1700000020.0,
        },
    ]
    (d_ok / "http_requests.jsonl").write_text(
        "\n".join(json.dumps(e) for e in traffic_entries), encoding="utf-8"
    )

    # Second scan: absent log (http_requests.jsonl missing)
    scan_no_traffic = "scan_traffic_missing"
    d_missing = ui_harness.output_dir / scan_no_traffic
    d_missing.mkdir(parents=True, exist_ok=True)
    (d_missing / "report.html").write_text("<html><body>Scan without traffic</body></html>", encoding="utf-8")
    (d_missing / "scan_config.json").write_text(json.dumps({"config": {"url": "http://example2.local"}}), encoding="utf-8")
    (d_missing / "evidence.json").write_text(json.dumps({"status": "done", "target": "http://example2.local", "findings": []}), encoding="utf-8")

    # Third scan: has traffic log, but findings endpoint fails/is unavailable (evidence.json missing)
    scan_findings_unavail = "scan_traffic_findings_fail"
    d_unavail = ui_harness.output_dir / scan_findings_unavail
    d_unavail.mkdir(parents=True, exist_ok=True)
    (d_unavail / "report.html").write_text("<html><body>Scan unavail findings</body></html>", encoding="utf-8")
    (d_unavail / "scan_config.json").write_text(json.dumps({"config": {"url": "http://example3.local"}}), encoding="utf-8")
    (d_unavail / "http_requests.jsonl").write_text(
        json.dumps({
            "id": "req_301",
            "method": "GET",
            "url": "http://example3.local/unavail",
            "status": 200,
            "ts": 1700000030.0,
        }),
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])

    # Navigate to /app#/traffic?scan=scan_traffic_ok
    page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_with_traffic}", wait_until="domcontentloaded")
    page.wait_for_function("() => location.hash.includes('/traffic')")
    page.locator("#trafficSurface").wait_for(state="visible")

    # Assert active rail button and header title
    assert page.locator('[data-route="traffic"]').get_attribute("aria-current") == "page"
    assert page.locator("#viewTitle").inner_text() == "Traffic"

    # Wait for traffic rows to render
    page.locator(".traffic-row").first.wait_for(state="visible")
    rows = page.locator(".traffic-row")
    assert rows.count() == 2

    # Check first row displays GET and redacted URL
    first_row = rows.first
    assert "GET" in first_row.inner_text()
    assert "200" in first_row.inner_text()
    assert "<redacted>" in first_row.inner_text()
    assert "cat=electronics" in first_row.inner_text()

    # Detail panel: action buttons check
    page.locator(".traffic-actions-card").wait_for(state="visible")

    # Replay, mutate, and send-to-proxy must be visibly disabled with 'not available in this version'
    replay_btn = page.locator('.traffic-action-btn:has-text("リプレイ")')
    assert replay_btn.is_disabled()
    assert "not available in this version" in replay_btn.inner_text()

    mutate_btn = page.locator('.traffic-action-btn:has-text("改変送信")')
    assert mutate_btn.is_disabled()
    assert "not available in this version" in mutate_btn.inner_text()

    proxy_btn = page.locator('.traffic-action-btn:has-text("プロキシへ送信")')
    assert proxy_btn.is_disabled()
    assert "not available in this version" in proxy_btn.inner_text()

    # Open-in-browser is enabled
    browser_btn = page.locator('.traffic-action-btn:has-text("ブラウザで開く")')
    assert not browser_btn.is_disabled()
    assert browser_btn.get_attribute("href") is not None

    # Cross-links check
    crawl_cross_link = page.locator('.traffic-cross-link:has-text("Crawl Graph")')
    assert crawl_cross_link.is_visible()
    assert "crawl" in crawl_cross_link.get_attribute("href")

    findings_cross_link = page.locator('.traffic-cross-link:has-text("Findings")')
    assert findings_cross_link.is_visible()
    assert "findings" in findings_cross_link.get_attribute("href")
    # For scan_traffic_ok, findings actually loaded with 0 findings -> renders "0 件"
    assert "0 件" in findings_cross_link.inner_text()

    # Input-point kinds chips check
    query_chip = page.locator('.traffic-ip-chip:has-text("QUERY")')
    assert query_chip.is_visible()
    assert "(2)" in query_chip.inner_text()

    # Sentinel test: dummy secret must NOT appear in any rendered DOM text, URL, or localStorage
    page_content = page.content()
    assert SENTINEL_TRAFFIC_TOKEN not in page_content
    assert SENTINEL_TRAFFIC_SECRET not in page_content
    assert SENTINEL_TRAFFIC_TOKEN not in page.url
    assert SENTINEL_TRAFFIC_SECRET not in page.url

    storage_data = page.evaluate("() => JSON.stringify(window.localStorage)")
    assert SENTINEL_TRAFFIC_TOKEN not in storage_data
    assert SENTINEL_TRAFFIC_SECRET not in storage_data

    # Dummy secret typed into search must NOT appear in URL, hash, or localStorage
    dummy_search_secret = "SENTINEL_DUMMY_SEARCH_SECRET_99999"
    page.locator(".traffic-search-input").fill(dummy_search_secret)
    # Check that search filter does not leak dummy secret into list or detail DOM text
    list_pane_text = page.locator(".traffic-list-pane").inner_text()
    detail_pane_text = page.locator(".traffic-detail-pane").inner_text()
    assert dummy_search_secret not in list_pane_text
    assert dummy_search_secret not in detail_pane_text
    assert dummy_search_secret not in page.locator("#trafficSurface").inner_text()
    assert dummy_search_secret not in page.url
    assert dummy_search_secret not in page.evaluate("() => location.hash")
    storage_data_search = page.evaluate("() => JSON.stringify(window.localStorage)")
    assert dummy_search_secret not in storage_data_search
    # Clear the search filter so subsequent scan entries are not filtered out
    page.locator(".traffic-search-input").fill("")

    # Test unavailable/failed findings count on scan_findings_unavail:
    page.locator(".traffic-scan-select").select_option(scan_findings_unavail)
    page.locator(".traffic-row").first.wait_for(state="visible")
    page.locator(".traffic-row").first.click()
    findings_unavail_link = page.locator('.traffic-cross-link:has-text("Findings")')
    assert findings_unavail_link.is_visible()
    # Must render 'unknown' / 未読込, NEVER '0 件' or '(0)'
    assert "unknown" in findings_unavail_link.inner_text().lower() or "未読込" in findings_unavail_link.inner_text()
    assert "0 件" not in findings_unavail_link.inner_text()
    assert "(0)" not in findings_unavail_link.inner_text()

    # Now switch to the scan without traffic audit log (test explicit unavailable state)
    page.locator(".traffic-scan-select").select_option(scan_no_traffic)
    page.locator(".traffic-unavailable-box").wait_for(state="visible")

    unavail_box = page.locator(".traffic-unavailable-box")
    assert "unavailable" in unavail_box.inner_text().lower() or "利用できません" in unavail_box.inner_text()
    assert "http_requests.jsonl" in unavail_box.inner_text()


def test_traffic_view_distinguishes_observation_capture_truncation_missing_and_storage(ui_harness: UIHarness):
    """Traffic UI が取得済み・欠損・truncation・保存状況を区別して表示する。"""
    require_browser()
    scan_obs = "scan_obs_states"
    scan_dir = ui_harness.output_dir / scan_obs
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "report.html").write_text("<html><body>Observation states</body></html>", encoding="utf-8")
    (scan_dir / "scan_config.json").write_text(json.dumps({"config": {"url": "http://127.0.0.1:9999"}}), encoding="utf-8")
    (scan_dir / "evidence.json").write_text(
        json.dumps({"status": "done", "target": "http://127.0.0.1:9999", "findings": []}),
        encoding="utf-8",
    )

    records = [
        {
            "id": "obs_captured",
            "method": "GET",
            "url": "http://127.0.0.1:9999/captured",
            "source": "manual_browser",
            "status": 200,
            "request_headers": {"Accept": "text/html"},
            "response_headers": {"Content-Type": "text/html"},
            "response_body": "<html>ok</html>",
            "ts": 1700000100.0,
            "observation": {
                "capture_id": "obs_captured",
                "source": "manual_browser",
                "actor": "human",
                "protocol": "http",
                "protocol_supported": True,
                "capture_status": {
                    "state": "captured",
                    "request_body_status": "not_applicable",
                    "response_body_status": "captured",
                    "missing_fields": [],
                    "omitted_fields": [],
                    "truncated_fields": [],
                    "storage_status": "persisted",
                },
            },
        },
        {
            "id": "obs_partial",
            "method": "POST",
            "url": "http://127.0.0.1:9999/partial",
            "source": "proxy",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "response_headers": {"Content-Type": "application/json"},
            "ts": 1700000101.0,
            "observation": {
                "capture_id": "obs_partial",
                "source": "proxy",
                "actor": "proxy",
                "protocol": "http",
                "protocol_supported": True,
                "capture_status": {
                    "state": "partial",
                    "request_body_status": "missing",
                    "response_body_status": "missing",
                    "missing_fields": ["request_body", "response_body"],
                    "omitted_fields": [],
                    "truncated_fields": [],
                    "storage_status": "persisted",
                },
            },
        },
        {
            "id": "obs_truncated",
            "method": "GET",
            "url": "http://127.0.0.1:9999/truncated",
            "source": "scanner",
            "status": 200,
            "request_headers": {"Accept": "text/plain"},
            "response_headers": {"Content-Type": "text/plain"},
            "response_body": "X" * 400,
            "ts": 1700000102.0,
            "observation": {
                "capture_id": "obs_truncated",
                "source": "scanner",
                "actor": "scanner",
                "protocol": "http",
                "protocol_supported": True,
                "capture_status": {
                    "state": "truncated",
                    "request_body_status": "not_applicable",
                    "response_body_status": "truncated",
                    "missing_fields": [],
                    "omitted_fields": [],
                    "truncated_fields": ["response_body"],
                    "storage_status": "memory_only",
                },
            },
        },
    ]
    with open(scan_dir / "http_requests.jsonl", "w", encoding="utf-8") as fp:
        for rec in records:
            fp.write(json.dumps(rec) + "\n")

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    page.goto(f"{ui_harness.server_url}/app#/traffic?scan={scan_obs}", wait_until="domcontentloaded")
    page.wait_for_function("() => location.hash.includes('/traffic')")
    page.locator("#trafficSurface").wait_for(state="visible")
    page.locator(".traffic-row").first.wait_for(state="visible")
    rows = page.locator(".traffic-row")
    assert rows.count() == 3

    # 1. captured / persisted
    rows.nth(0).click()
    card0 = page.locator(".traffic-observation-card")
    card0.wait_for(state="visible")
    assert card0.get_attribute("data-capture-state") == "captured"
    assert card0.get_attribute("data-storage-status") == "persisted"

    # 2. partial / missing fields
    rows.nth(1).click()
    card1 = page.locator(".traffic-observation-card")
    assert card1.get_attribute("data-capture-state") == "partial"
    assert "欠損" in card1.inner_text()
    assert "response_body" in card1.inner_text()

    # 3. truncated / memory_only
    rows.nth(2).click()
    card2 = page.locator(".traffic-observation-card")
    assert card2.get_attribute("data-capture-state") == "truncated"
    assert card2.get_attribute("data-storage-status") == "memory_only"
    assert "切詰め" in card2.inner_text()


def test_passive_observation_e2e_zero_resend_with_real_browser(tmp_path: Path):
    """実ブラウザ(Playwright) + NetworkCapture + PassiveObservationPipeline で余計な再送がゼロ。"""
    require_browser()
    import http.server
    import threading
    from playwright.sync_api import sync_playwright
    from wscan.browser import NetworkCapture
    from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline
    from wscan.request_logger import RequestLogger

    hit_paths: list[str] = []

    class _CountingHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hit_paths.append(self.path)
            body = b"<html><body><h1>Passive Zero Resend</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CountingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}"
        req_logger = RequestLogger(tmp_path, enabled=True)
        pipeline = PassiveObservationPipeline(
            ObservationConfig(enabled=True, target_urls=(base_url,), persist_to_audit_log=True),
            audit_logger=req_logger,
        )
        net = NetworkCapture(logger=req_logger, observation_pipeline=pipeline)

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            page.on("request", net.on_request)
            page.on("response", net.on_response)
            page.goto(f"{base_url}/target-page", wait_until="domcontentloaded")
            browser.close()

        # /target-page への到達は厳密に 1 回（観測による余計な再送がゼロ）
        assert hit_paths.count("/target-page") == 1
        assert pipeline.status()["stats"]["retained"] >= 1
    finally:
        server.shutdown()
        server.server_close()
