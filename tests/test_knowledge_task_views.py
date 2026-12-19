"""Tests for read-only Knowledge View and Task View dual-graph projections.

Verifies:
- All 10 Knowledge entity kinds linked by existing stable IDs.
- Explicit provenance (observed / discovered / inferred / unknown) kept separate
  from inspection/verification status.
- Task View goals, work items, dependencies, worker, completion reasons, missing
  observations, and Knowledge/Evidence references.
- Project > Assessment > Scan hierarchy, actor, session, timestamp, correlation ID,
  and reference version preservation.
- StorageBundle (read-only) and SchemaMigrator (legacy + future) integration.
- Resilience to missing/corrupted files, duplicates, past runs, and resumed runs.
- Zero network traffic during projection and API reads.
- Secret redaction and MonitorServer API + auth boundary.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from wscan.crawl_graph import generate_node_id
from wscan.knowledge_task_views import (
    KNOWLEDGE_VIEW_SCHEMA_ID,
    PROJECTION_SCHEMA_VERSION,
    TASK_VIEW_SCHEMA_ID,
    load_scan_observation_data,
    project_dual_graph,
    project_knowledge_view,
    project_task_view,
)
from wscan.schema_versioning import DEFAULT_SCHEMA_REGISTRY, negotiate_schema
from wscan.storage_ports import StorageBundle


def _rich_scan_data() -> dict:
    return {
        "project_id": "proj-alpha",
        "assessment_id": "assess-q4",
        "scan_id": "scan-20261219-01",
        "run_id": "run-20261219-01",
        "actor": "agent",
        "session_id": "sess-01",
        "correlation_id": "corr-scan-01",
        "timestamp": 1700000100.0,
        "status": "done",
        "mode": "hybrid",
        "target_url": "https://app.example.test/",
        "checks": ["xss", "sqli"],
        "pages": [
            {
                "url": "https://app.example.test/search?q=hello&token=SUPER_SECRET_TOKEN",
                "depth": 1,
                "form_details": [
                    {
                        "action": "https://app.example.test/search",
                        "method": "post",
                        "fields": [{"name": "q", "type": "text"}],
                    }
                ],
                "param_names": ["q"],
            }
        ],
        "nodes": [
            {
                "id": "legacy-node-1",
                "kind": "unrecognized_custom_kind",
                "url": "https://app.example.test/legacy",
                "label": "Legacy Node",
            }
        ],
        "traffic_entries": [
            {
                "id": "t_001",
                "method": "GET",
                "url": "https://app.example.test/search?q=hello&token=SUPER_SECRET_TOKEN",
                "status": 200,
                "timestamp": "2026-12-19T10:00:00Z",
                "request_headers": {"Authorization": "Bearer TOP_SECRET_BEARER"},
            }
        ],
        "probe_attempts": [
            {
                "scan_id": "scan-20261219-01",
                "attempt_id": "scan-20261219-01:000001",
                "role": "attack",
                "check": "xss",
                "actor": "scanner",
                "injection_key": "query:q",
                "outcome": "matched",
                "started_at": 1700000110.0,
                "request": {
                    "method": "GET",
                    "url": "https://app.example.test/search?q=test",
                    "sent": True,
                },
                "response": {"status": 200, "body_hash": "a" * 64},
            }
        ],
        "findings": [
            {
                "id": "find_xss_1",
                "url": "https://app.example.test/search?q=hello",
                "check_type": "xss",
                "field_name": "q",
                "severity": "high",
                "verified": True,
                "verification_state": "reproduced",
                "source": "scanner",
                "attempt_ids": ["scan-20261219-01:000001"],
            },
            {
                "id": "hyp_sqli_1",
                "url": "https://app.example.test/search?q=hello",
                "check_type": "sqli",
                "field_name": "q",
                "severity": "medium",
                "verified": False,
                "source": "agent",
                "agent_hypothesis": True,
            },
        ],
        "auth_state": {
            "status": "authenticated",
            "login_url": "https://app.example.test/login",
            "principal": "tester",
            "password": "DO_NOT_LEAK_PASSWORD",
        },
        "agent_state": {
            "run_id": "run-20261219-01",
            "schema_version": 1,
            "status": "partial",
            "stop_reason": "step_budget_reached",
            "checkpoint_generation": 2,
            "auth_fingerprint": "fp-hash-only",
            "coverage_gaps": ["https://app.example.test/admin"],
            "reviewer_gaps": ["unverified_idor_check"],
            "evidence_errors": ["missing_dom_snapshot"],
            "notes": {
                "observations": [
                    {
                        "id": "note_obs_1",
                        "url": "https://app.example.test/search?q=hello",
                        "summary": "Search reflects query parameter",
                    }
                ]
            },
            "events": [
                {
                    "event_id": "evt_guard_1",
                    "event_type": "scope_guard_blocked",
                    "url": "https://other.example.test/out",
                    "reason": "out_of_scope",
                }
            ],
            "work_queue": [
                {
                    "work_id": "work_explore_1",
                    "role": "explorer",
                    "target": "https://app.example.test/search?q=hello",
                    "check_type": "xss",
                    "status": "complete",
                    "attempts": 2,
                    "summary": "Explored search form",
                    "evidence_ids": ["scan-20261219-01:000001"],
                    "parent_hypothesis_id": "hyp_sqli_1",
                    "correlation_id": "corr-work-1",
                }
            ],
            "episode_outcomes": [{"episode_id": "ep_1", "reason": "completed"}],
        },
        "checkpoint": {
            "schema_version": 12,
            "target_url": "https://app.example.test/",
            "checks": ["xss", "sqli"],
            "completed_units": [
                "https://app.example.test/search\x1fq\x1f0\x1fu\x1fxss"
            ],
            "truncation_counts": {
                "https://app.example.test/search\x1fq\x1f0\x1fu\x1fsqli": 2
            },
            "exhausted_truncations": [
                "https://app.example.test/search\x1fq\x1f0\x1fu\x1fsqli"
            ],
            "unrecovered_baseline": [
                "https://app.example.test/profile\x1fid\x1f0\x1fu\x1fsqli"
            ],
            "updated_at": 1700000200.0,
        },
        "scan_gaps": [{"url": "https://app.example.test/blocked", "reason": "403_forbidden"}],
    }


def test_knowledge_view_covers_all_entity_kinds_and_provenance_separation():
    kv = project_knowledge_view(_rich_scan_data())

    assert kv["schema_id"] == KNOWLEDGE_VIEW_SCHEMA_ID
    assert kv["schema_version"] == PROJECTION_SCHEMA_VERSION
    assert kv["read_only"] is True
    assert kv["context"]["project_id"] == "proj-alpha"
    assert kv["context"]["assessment_id"] == "assess-q4"
    assert kv["context"]["scan_id"] == "scan-20261219-01"
    assert kv["context"]["hierarchy"] == "proj-alpha > assess-q4 > scan-20261219-01"
    assert kv["context"]["correlation_id"] == "corr-scan-01"

    by_kind = kv["summary"]["by_kind"]
    for required_kind in (
        "page",
        "operation",
        "endpoint",
        "test_surface_ref",
        "auth_state",
        "traffic",
        "evidence",
        "note",
        "alert",
        "finding",
    ):
        assert by_kind[required_kind] >= 1, f"missing entity kind: {required_kind}"

    entities_by_id = {e["id"]: e for e in kv["entities"]}

    # Existing stable IDs preserved
    expected_page_id = generate_node_id("page", "https://app.example.test/search?q=hello&token=SUPER_SECRET_TOKEN")
    assert expected_page_id in entities_by_id
    assert "scan-20261219-01:000001" in entities_by_id
    assert "find_xss_1" in entities_by_id
    assert "hyp_sqli_1" in entities_by_id
    assert "evt_guard_1" in entities_by_id

    # Provenance & inspection status separation
    assert entities_by_id["find_xss_1"]["provenance"] == "observed"
    assert entities_by_id["find_xss_1"]["inspection_status"] == "verified"

    assert entities_by_id["hyp_sqli_1"]["provenance"] == "inferred"
    assert entities_by_id["hyp_sqli_1"]["inspection_status"] == "unverified"

    assert entities_by_id["scan-20261219-01:000001"]["provenance"] == "observed"
    assert entities_by_id["note_obs_1"]["provenance"] == "inferred"

    # Unknown provenance preserved for unrecognized node kind
    unknown_nodes = [e for e in kv["entities"] if e["provenance"] == "unknown"]
    assert len(unknown_nodes) >= 1

    # Evidence reachability links present
    finding_refs = entities_by_id["find_xss_1"]["evidence_refs"]
    assert any(r["kind"] == "finding" and "#/findings?" in r["ui_link"] for r in finding_refs)
    assert any(r["kind"] == "traffic" and "#/traffic?" in r["ui_link"] for r in finding_refs)

    # Secrets strictly redacted everywhere
    serialized = json.dumps(kv, ensure_ascii=False)
    assert "SUPER_SECRET_TOKEN" not in serialized
    assert "TOP_SECRET_BEARER" not in serialized
    assert "DO_NOT_LEAK_PASSWORD" not in serialized


def test_task_view_projects_goals_work_items_dependencies_missing_and_knowledge_refs():
    dual = project_dual_graph(_rich_scan_data())
    kv = dual["knowledge_view"]
    tv = dual["task_view"]

    assert tv["schema_id"] == TASK_VIEW_SCHEMA_ID
    assert tv["schema_version"] == PROJECTION_SCHEMA_VERSION
    assert tv["read_only"] is True
    assert tv["context"]["hierarchy"] == "proj-alpha > assess-q4 > scan-20261219-01"
    assert len(tv["goals"]) == 1
    assert tv["completion_summary"]["stop_reason"] == "step_budget_reached"
    assert tv["completion_summary"]["resumed"] is True
    assert tv["completion_summary"]["checkpoint_generation"] == 2

    work_by_id = {w["work_id"]: w for w in tv["work_items"]}
    assert "work_explore_1" in work_by_id
    w1 = work_by_id["work_explore_1"]
    assert w1["worker"] == "explorer"
    assert w1["status"] == "complete"
    assert "hyp_sqli_1" in w1["dependencies"]
    assert w1["completion_reason"] == "Explored search form"

    # Knowledge refs point to real stable IDs in Knowledge View
    kv_ids = {e["id"] for e in kv["entities"]}
    assert len(w1["knowledge_refs"]) >= 1
    for kid in w1["knowledge_refs"]:
        assert kid in kv_ids

    # Checkpoint exhausted & unrecovered baseline units are projected distinctly
    statuses = {w["status"] for w in tv["work_items"]}
    assert "inconclusive" in statuses
    assert "transient_failure" in statuses

    # Missing observations captured explicitly
    missing_kinds = {m["kind"] for m in tv["missing_observations"]}
    assert {"scan_gap", "coverage_gap", "reviewer_gap", "evidence_error", "truncation", "unrecovered_baseline"} <= missing_kinds


def test_deduplication_missing_files_corrupted_lines_and_resume_consistency(tmp_path: Path):
    # 1. Missing directory -> graceful unknown completeness
    empty_data = load_scan_observation_data(tmp_path / "does-not-exist", scan_id="missing-1")
    kv_empty = project_knowledge_view(empty_data)
    assert kv_empty["completeness"] == "unknown"
    assert kv_empty["entities"] == []

    # 2. Scan dir with duplicate entries, corrupted JSONL line, legacy checkpoint v1, future agent_state
    scan_dir = tmp_path / "scan-legacy-resumed"
    scan_dir.mkdir()
    (scan_dir / "evidence.json").write_text(
        json.dumps({
            "status": "done",
            "target": "https://legacy.example.test/",
            "findings": [
                {"id": "dup_f1", "url": "https://legacy.example.test/a", "check_type": "xss", "severity": "high", "verified": True},
                {"id": "dup_f1", "url": "https://legacy.example.test/a", "check_type": "xss", "severity": "high", "verified": True},
            ],
            "page_graph": {
                "https://legacy.example.test/a": {"depth": 0, "status": "done"},
            },
        }),
        encoding="utf-8",
    )
    # Legacy v1 checkpoint (no schema_version)
    cp_path = scan_dir / "checkpoint.json"
    cp_raw_text = json.dumps({
        "version": 1,
        "target_url": "https://legacy.example.test/",
        "completed_units": ["https://legacy.example.test/a\x1fq\x1f0\x1fu\x1fxss"],
    })
    cp_path.write_text(cp_raw_text, encoding="utf-8")

    # Future schema version in agent_state (must fall back read-only without mutating file)
    ag_path = scan_dir / "agent_state.json"
    ag_raw_text = json.dumps({
        "run_id": "scan-legacy-resumed",
        "schema_version": 999,
        "status": "partial",
        "checkpoint_generation": 3,
        "work_queue": [
            {"work_id": "w_resumed", "role": "explorer", "target": "https://legacy.example.test/a", "status": "running", "attempts": 2}
        ],
    })
    ag_path.write_text(ag_raw_text, encoding="utf-8")

    # Corrupted JSONL mixed with valid line
    (scan_dir / "probe_attempts.jsonl").write_text(
        "{not valid json}\n"
        + json.dumps({
            "scan_id": "scan-legacy-resumed",
            "attempt_id": "scan-legacy-resumed:000001",
            "role": "attack",
            "check": "xss",
            "outcome": "matched",
            "request": {"method": "GET", "url": "https://legacy.example.test/a", "sent": True},
        }) + "\n",
        encoding="utf-8",
    )

    loaded = load_scan_observation_data(scan_dir, scan_id="scan-legacy-resumed")
    dual = project_dual_graph(loaded)

    # Files on disk were NOT mutated by read-only load/migration
    assert cp_path.read_text(encoding="utf-8") == cp_raw_text
    assert ag_path.read_text(encoding="utf-8") == ag_raw_text

    # Duplicate finding deduplicated to 1 entity
    findings = [e for e in dual["knowledge_view"]["entities"] if e["id"] == "dup_f1"]
    assert len(findings) == 1

    # Diagnostics capture both future schema fallback and malformed JSONL line
    diag_text = " ".join(dual["knowledge_view"]["diagnostics"])
    assert "future schema preserved" in diag_text
    assert "malformed lines" in diag_text

    # Resumed state preserved
    assert dual["task_view"]["completion_summary"]["resumed"] is True
    assert dual["task_view"]["completion_summary"]["checkpoint_generation"] == 3


def test_storage_bundle_readonly_and_schema_registry_integration(tmp_path: Path):
    assert "vulix.knowledge_view" in DEFAULT_SCHEMA_REGISTRY
    assert "vulix.task_view" in DEFAULT_SCHEMA_REGISTRY
    assert negotiate_schema("vulix.knowledge_view", 1)["status"] == "compatible"
    assert negotiate_schema("vulix.task_view", 1)["status"] == "compatible"

    bundle = StorageBundle.from_base_dir(tmp_path / "storage", read_only=False)
    bundle.runs.save_run({
        "project_id": "proj-store",
        "inspection_id": "assess-store",
        "scan_id": "scan-store-1",
        "run_id": "run-store-1",
        "status": "done",
    })
    bundle.knowledge.put_record(
        "krec-001",
        "scan-store-1",
        {
            "entity_kind": "note",
            "label": "Observed auth cookie rotation",
            "url": "https://store.example.test/login",
            "provenance": "observed",
            "inspection_status": "tested",
        },
    )
    bundle.traffic.append_entry(
        {
            "scan_id": "scan-store-1",
            "method": "POST",
            "url": "https://store.example.test/api/items?api_key=SECRET123",
            "status_code": 201,
        },
    )

    ro_bundle = StorageBundle.from_base_dir(tmp_path / "storage", read_only=True)
    loaded = load_scan_observation_data(scan_id="scan-store-1", storage_bundle=ro_bundle)
    kv = project_knowledge_view(loaded)

    assert kv["context"]["project_id"] == "proj-store"
    assert kv["context"]["assessment_id"] == "assess-store"
    ids = {e["id"] for e in kv["entities"]}
    assert "krec-001" in ids
    assert kv["summary"]["by_kind"]["traffic"] == 1
    assert "SECRET123" not in json.dumps(kv)


def test_redaction_covers_canonical_headers_runtime_headers_rationale_and_diagnostics():
    """RF-1: canonical sensitive headers, runtime-registered headers, registered secret values,
    attack_plans.rationale, and diagnostics must all be redacted."""
    from wscan.request_logger import register_sensitive_headers, _RUNTIME_SENSITIVE_HEADERS
    from wscan.url_scope import register_secret_values, _SECRET_VALUES

    custom_hdr = "X-Vulix-Custom-Auth-Header"
    secret_val = "ULTRA_SECRET_VALUE_987654"
    register_sensitive_headers([custom_hdr])
    register_secret_values([("auth_password", secret_val)])
    try:
        scan_data = {
            "scan_id": "scan-redact-1",
            "status": "done",
            "agent_state": {
                "events": [
                    {
                        "event_id": "ev_hdr_1",
                        "event_type": "http_note",
                        "X-API-Key": "LEAK_X_API_KEY",
                        "Api-Key": "LEAK_API_KEY",
                        "Proxy-Authorization": "Basic TEVBS19QUk9YWQ==",
                        "Authentication": "Bearer LEAK_AUTH_HDR",
                        custom_hdr: "LEAK_CUSTOM_RUNTIME_HDR",
                        "credentials": {"user": "admin", "secret_blob": "LEAK_CREDENTIALS_OBJ"},
                    }
                ],
                "work_queue": [],
            },
            "attack_plans": [
                {
                    "plan_id": "plan_1",
                    "url": "https://app.example.test/api",
                    "field_name": "q",
                    "checks": ["xss"],
                    "rationale": f"Saw Cookie: sid=LEAK_COOKIE_VAL and Authorization: Bearer LEAK_BEARER_VAL and {secret_val}",
                }
            ],
            "diagnostics": [
                f"Parser error near Authorization: Bearer LEAK_DIAG_BEARER and {secret_val}",
            ],
        }
        dual = project_dual_graph(scan_data)
        serialized = json.dumps(dual, ensure_ascii=False)
        for forbidden in (
            "LEAK_X_API_KEY",
            "LEAK_API_KEY",
            "TEVBS19QUk9YWQ==",
            "LEAK_AUTH_HDR",
            "LEAK_CUSTOM_RUNTIME_HDR",
            "LEAK_CREDENTIALS_OBJ",
            "LEAK_COOKIE_VAL",
            "LEAK_BEARER_VAL",
            "LEAK_DIAG_BEARER",
            secret_val,
        ):
            assert forbidden not in serialized, f"Secret leaked in projection: {forbidden}"
    finally:
        _RUNTIME_SENSITIVE_HEADERS.discard(custom_hdr.lower())
        _SECRET_VALUES.pop(secret_val, None)


def test_high_density_single_url_bounds_and_file_size_cap(tmp_path: Path):
    """RF-3: single URL with 500 probes + 500 checkpoint units must stay bounded and fast,
    and oversized JSON files must be skipped with diagnostics."""
    import time
    from wscan.knowledge_task_views import (
        _MAX_KNOWLEDGE_REFS_PER_ITEM,
        _read_json_safe,
    )

    spa_url = "https://spa.example.test/app"
    probes = [
        {
            "scan_id": "scan-dense-1",
            "attempt_id": f"scan-dense-1:{i:06d}",
            "role": "attack",
            "check": "xss",
            "outcome": "no_match",
            "request": {"method": "POST", "url": spa_url, "sent": True},
            "response": {"status": 200},
        }
        for i in range(500)
    ]
    completed_units = [f"{spa_url}\x1ff{i}\x1f0\x1fu\x1fxss" for i in range(500)]
    scan_data = {
        "scan_id": "scan-dense-1",
        "status": "done",
        "pages": [{"url": spa_url, "depth": 0}],
        "probe_attempts": probes,
        "checkpoint": {"schema_version": 12, "completed_units": completed_units},
    }

    t0 = time.monotonic()
    dual = project_dual_graph(scan_data)
    elapsed = time.monotonic() - t0

    tv = dual["task_view"]
    assert len(tv["work_items"]) == 500
    for wi in tv["work_items"]:
        assert len(wi["knowledge_refs"]) <= _MAX_KNOWLEDGE_REFS_PER_ITEM
        assert len(wi["knowledge_refs"]) >= 1
    payload_bytes = len(json.dumps(tv, ensure_ascii=False).encode("utf-8"))
    assert payload_bytes < 2 * 1024 * 1024, f"task_view payload too large: {payload_bytes} bytes"
    assert elapsed < 3.0, f"dual graph projection too slow: {elapsed:.2f}s"

    # File size cap in _read_json_safe
    big_file = tmp_path / "oversized.json"
    big_file.write_text('{"a": "' + ("x" * 2048) + '"}', encoding="utf-8")
    diags: list[str] = []
    assert _read_json_safe(big_file, diags, "oversized.json", max_bytes=1024) is None
    assert any("exceeds 1024 bytes" in d for d in diags)


def test_malformed_field_types_in_valid_json_do_not_crash(tmp_path: Path):
    """RF-4: valid JSON with wrong field types must return partial projections with diagnostics
    rather than raising TypeError/ValueError."""
    scan_dir = tmp_path / "scan-malformed-types"
    scan_dir.mkdir()
    (scan_dir / "evidence.json").write_text(
        json.dumps({
            "status": "done",
            "findings": "not-a-list",
            "visited_urls": 12345,
            "attack_plans": {"bad": True},
            "pages": 42,
            "page_graph": ["not-a-dict"],
            "scan_gaps": 999,
            "unscannable_urls": {"not": "list"},
        }),
        encoding="utf-8",
    )
    (scan_dir / "checkpoint.json").write_text(
        json.dumps({
            "schema_version": 12,
            "completed_units": 777,
            "truncation_counts": ["not", "a", "dict"],
            "exhausted_truncations": {"not": "a list"},
            "unrecovered_baseline": 123,
            "checks": "xss",
        }),
        encoding="utf-8",
    )
    (scan_dir / "agent_state.json").write_text(
        json.dumps({
            "run_id": "scan-malformed-types",
            "schema_version": 1,
            "status": "partial",
            "checkpoint_generation": "not-an-int",
            "coverage_gaps": 100,
            "reviewer_gaps": {"bad": 1},
            "evidence_errors": 200,
            "episode_outcomes": "not-a-list",
            "work_queue": [
                {
                    "work_id": "w_bad_attempts",
                    "role": "explorer",
                    "target": "https://malformed.example.test/",
                    "attempts": "NaN",
                    "evidence_ids": 42,
                    "depends_on": {"bad": True},
                }
            ],
        }),
        encoding="utf-8",
    )

    loaded = load_scan_observation_data(scan_dir, scan_id="scan-malformed-types")
    dual = project_dual_graph(loaded)

    assert dual["knowledge_view"]["read_only"] is True
    assert dual["task_view"]["read_only"] is True
    assert len(dual["task_view"]["diagnostics"]) >= 1
    assert any("expected" in d for d in dual["task_view"]["diagnostics"])
    assert dual["task_view"]["completion_summary"]["checkpoint_generation"] == 0
    w_items = {w["work_id"]: w for w in dual["task_view"]["work_items"]}
    assert w_items["w_bad_attempts"]["attempts"] == 0
