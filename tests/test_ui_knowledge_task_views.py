"""UI unit (Node.js) and Playwright browser tests for Knowledge View and Task View."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess

from fastapi.testclient import TestClient

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness
from wscan.knowledge_task_views import KNOWLEDGE_VIEW_SCHEMA_ID, TASK_VIEW_SCHEMA_ID
from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value

ROOT = Path(__file__).resolve().parents[1]
KT_MODULE_JS = ROOT / "templates" / "ui" / "knowledge-task-module.js"


def _run_node(script: str) -> dict:
    proc = subprocess.run(
        ["node", "-"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(proc.stdout)


def test_knowledge_task_module_pure_functions():
    script = f"""
    const mod = require('{KT_MODULE_JS}');
    const provObserved = mod.formatProvenance('observed');
    const provUnknown = mod.formatProvenance('unexpected_value');
    const inspVerified = mod.formatInspectionStatus('verified');
    const inspUnverified = mod.formatInspectionStatus('unverified');

    const entities = [
      {{ id: 'e1', kind: 'finding', label: 'XSS on q', url: 'https://a.test/s', provenance: 'observed', inspection_status: 'verified', actor: 'scanner', evidence_refs: [{{ kind: 'finding', ref_id: 'f1', ui_link: '#/findings?scan=s1&finding=f1', api_path: '/api/v1/scans/s1/findings' }}] }},
      {{ id: 'e2', kind: 'finding', label: 'SQLi hyp', url: 'https://a.test/s', provenance: 'inferred', inspection_status: 'unverified', actor: 'agent', evidence_refs: [{{ kind: 'finding', ref_id: 'h1', ui_link: 'javascript:alert(1)' }}] }},
    ];
    const filteredInferred = mod.filterKnowledgeEntities(entities, {{ provenance: 'inferred' }});
    const filteredVerified = mod.filterKnowledgeEntities(entities, {{ inspection: 'verified' }});
    const safeLinks1 = mod.extractEvidenceLinks(entities[0]);
    const safeLinks2 = mod.extractEvidenceLinks(entities[1]);

    const kLink = mod.buildKnowledgeLink('s1', 'e1');
    const tLink = mod.buildTaskLink('s1', 'w1');

    console.log(JSON.stringify({{
      provObserved, provUnknown, inspVerified, inspUnverified,
      filteredInferredCount: filteredInferred.length,
      filteredVerifiedCount: filteredVerified.length,
      safeLinks1, safeLinks2, kLink, tLink,
    }}));
    """
    res = _run_node(script)
    assert res["provObserved"]["key"] == "observed"
    assert res["provUnknown"]["key"] == "unknown"
    assert res["inspVerified"]["key"] == "verified"
    assert res["inspUnverified"]["key"] == "unverified"
    assert res["filteredInferredCount"] == 1
    assert res["filteredVerifiedCount"] == 1
    assert res["safeLinks1"][0]["ui_link"] == "#/findings?scan=s1&finding=f1"
    # Unsafe javascript: URI is neutralized to safe hash route
    assert res["safeLinks2"][0]["ui_link"] == "#/crawl"
    assert res["kLink"] == "#/crawl?scan=s1&mode=knowledge&node=e1"
    assert res["tLink"] == "#/crawl?scan=s1&mode=tasks&task=w1"


def test_app_crawl_knowledge_and_task_views_reach_evidence(ui_harness: UIHarness):
    require_browser()
    scan_id = "scan-kt-ui-01"
    sdir = ui_harness.output_dir / scan_id
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "evidence.json").write_text(
        json.dumps({
            "status": "done",
            "target": "https://kt-ui.example.test/",
            "findings": [
                {
                    "id": "find_ui_1",
                    "url": "https://kt-ui.example.test/search",
                    "check_type": "xss",
                    "field_name": "q",
                    "severity": "high",
                    "verified": True,
                    "source": "scanner",
                }
            ],
            "page_graph": {
                "https://kt-ui.example.test/search": {"depth": 0, "status": "done"},
            },
        }),
        encoding="utf-8",
    )
    (sdir / "agent_state.json").write_text(
        json.dumps({
            "run_id": scan_id,
            "schema_version": 1,
            "status": "partial",
            "stop_reason": "step_budget_reached",
            "coverage_gaps": ["https://kt-ui.example.test/admin"],
            "work_queue": [
                {
                    "work_id": "work_ui_1",
                    "role": "explorer",
                    "target": "https://kt-ui.example.test/search",
                    "check_type": "xss",
                    "status": "complete",
                    "attempts": 1,
                    "summary": "Verified search endpoint",
                }
            ],
        }),
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/crawl?scan={scan_id}", wait_until="domcontentloaded")
        page.locator("#crawlSurface").wait_for(state="visible")

        # Switch to Knowledge View
        page.locator('#crawlSurface button[data-mode="knowledge"]').click()
        page.locator(".kt-knowledge-root").wait_for(state="visible")
        assert page.locator(".kt-knowledge-root tr[data-entity-id='find_ui_1']").is_visible()

        # Select finding entity and verify provenance + inspection badges + evidence link
        page.locator(".kt-knowledge-root tr[data-entity-id='find_ui_1']").click()
        assert page.locator(".kt-detail-pane [data-provenance='observed']").is_visible()
        assert page.locator(".kt-detail-pane [data-inspection-status='verified']").is_visible()
        ev_link = page.locator(".kt-detail-pane a.kt-evidence-link[data-evidence-kind='finding']").first
        assert ev_link.is_visible()
        assert "#/findings?" in (ev_link.get_attribute("href") or "")

        # Switch to Task View
        page.locator('#crawlSurface button[data-mode="tasks"]').click()
        page.locator(".kt-task-root").wait_for(state="visible")
        assert page.locator(".kt-task-root tr[data-work-id='work_ui_1']").is_visible()
        assert "step_budget_reached" in page.locator(".kt-task-root").inner_text()
        assert "https://kt-ui.example.test/admin" in page.locator(".kt-task-root").inner_text()

        # Click a Knowledge reference inside Task View -> jumps back to Knowledge View
        k_ref = page.locator(".kt-task-root a[data-knowledge-ref]").first
        assert k_ref.is_visible()
        k_ref.click()
        page.locator(".kt-knowledge-root").wait_for(state="visible")

        # Click Evidence link -> reaches Findings screen
        page.locator(".kt-knowledge-root tr[data-entity-id='find_ui_1']").click()
        page.locator(".kt-detail-pane a.kt-evidence-link[data-evidence-kind='finding']").first.click()
        page.locator("#findingsSurface").wait_for(state="visible")
    finally:
        page.close()


def test_zero_network_calls_and_monitor_api_endpoints(tmp_path: Path, monkeypatch):
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    scan_id = "scan-api-01"
    sdir = tmp_path / scan_id
    sdir.mkdir()
    (sdir / "evidence.json").write_text(
        json.dumps({
            "status": "done",
            "target": "https://api.example.test/",
            "findings": [
                {"id": "f_api_1", "url": "https://api.example.test/v1", "check_type": "xss", "severity": "high", "verified": True}
            ],
            "page_graph": {"https://api.example.test/v1": {"depth": 0, "status": "done"}},
        }),
        encoding="utf-8",
    )
    (sdir / "agent_state.json").write_text(
        json.dumps({
            "run_id": scan_id,
            "schema_version": 1,
            "status": "complete",
            "stop_reason": "goal_achieved",
            "work_queue": [
                {"work_id": "w_api_1", "role": "explorer", "target": "https://api.example.test/v1", "status": "complete", "attempts": 1}
            ],
        }),
        encoding="utf-8",
    )

    server = MonitorServer(port=0, auth_token="secret-tok")
    client = TestClient(server.app)

    assert client.get(f"/api/v1/scans/{scan_id}/knowledge-view").status_code == 401
    assert client.get(f"/api/v1/scans/{scan_id}/task-view").status_code == 401
    assert client.get(f"/api/v1/scans/{scan_id}/dual-graph").status_code == 401

    client.cookies.set(SESSION_COOKIE, _session_value("secret-tok"))

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Knowledge/Task view must not open network connections")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)

    r_kv = client.get(f"/api/v1/scans/{scan_id}/knowledge-view")
    assert r_kv.status_code == 200
    kv_json = r_kv.json()
    assert kv_json["schema_id"] == KNOWLEDGE_VIEW_SCHEMA_ID
    assert kv_json["read_only"] is True
    assert any(e["id"] == "f_api_1" for e in kv_json["entities"])

    r_tv = client.get(f"/api/v1/scans/{scan_id}/task-view")
    assert r_tv.status_code == 200
    tv_json = r_tv.json()
    assert tv_json["schema_id"] == TASK_VIEW_SCHEMA_ID
    assert any(w["work_id"] == "w_api_1" for w in tv_json["work_items"])

    r_dg = client.get(f"/api/v1/scans/{scan_id}/dual-graph")
    assert r_dg.status_code == 200
    dg_json = r_dg.json()
    assert dg_json["knowledge_view"]["schema_id"] == KNOWLEDGE_VIEW_SCHEMA_ID
    assert dg_json["task_view"]["schema_id"] == TASK_VIEW_SCHEMA_ID

    assert client.get("/api/v1/scan/knowledge-view").status_code == 200
    assert client.get("/api/v1/scan/task-view").status_code == 200
    assert client.get("/api/v1/scan/dual-graph").status_code == 200

    assert client.get("/api/v1/scans/nonexistent-scan/knowledge-view").status_code == 404
    assert client.get("/api/v1/scans/nonexistent-scan/task-view").status_code == 404
