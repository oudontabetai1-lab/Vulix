"""Sasori Provider と CrawlerProvider 契約の純粋単体テスト（サーバー/サブプロセス不使用）。"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from wscan.crawler_provider import (
    BuiltinCrawlerProvider,
    CrawlerProviderState,
    CrawlerRunResult,
    evaluate_provider_completeness,
    record_provider_notes,
)
from wscan.permission_boundary import ExecutionProfile, PermissionBoundary
from wscan.sasori_provider import (
    SASORI_PINNED_SHA,
    SasoriProvider,
    build_phase2_include_regex,
    build_sasori_scan_payload,
    check_sasori_availability,
    is_loopback_target_url,
    resolve_sasori_dir,
    should_fallback_to_bfs,
)


def _make_fake_sasori_dir(tmp_path: Path, *, with_entry: bool = True, sha: str | None = SASORI_PINNED_SHA) -> Path:
    root = tmp_path / "sasori"
    (root / "dist" / "bin").mkdir(parents=True, exist_ok=True)
    if with_entry:
        (root / "dist" / "bin" / "index.js").write_text("// stub\n", encoding="utf-8")
    if sha is not None:
        (root / "dist" / ".vulix-sasori-sha").write_text(sha + "\n", encoding="utf-8")
    return root


def test_availability_order_feature_disabled_first(tmp_path: Path):
    avail = check_sasori_availability(feature_enabled=False, sasori_dir="")
    assert not avail.available
    assert avail.status == "unavailable"
    assert avail.reason == "feature_disabled"
    pub = avail.to_public_dict()
    assert pub == {
        "provider": "sasori",
        "status": "unavailable",
        "available": False,
        "reason": "feature_disabled",
    }
    assert "sasori_dir" not in pub


def test_availability_binary_missing_when_dir_empty_or_no_index(tmp_path: Path):
    avail_empty = check_sasori_availability(feature_enabled=True, sasori_dir="")
    assert avail_empty.reason == "sasori_binary_missing"

    root = _make_fake_sasori_dir(tmp_path, with_entry=False, sha=SASORI_PINNED_SHA)
    avail_no_bin = check_sasori_availability(feature_enabled=True, sasori_dir=str(root))
    assert avail_no_bin.reason == "sasori_binary_missing"


def test_availability_unsupported_version_when_sha_missing_or_mismatch(tmp_path: Path):
    root_missing_sha = _make_fake_sasori_dir(tmp_path / "a", with_entry=True, sha=None)
    avail1 = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root_missing_sha), node_executable="/bin/sh"
    )
    assert not avail1.available
    assert avail1.reason == "unsupported_version"

    root_wrong_sha = _make_fake_sasori_dir(tmp_path / "b", with_entry=True, sha="0" * 40)
    avail2 = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root_wrong_sha), node_executable="/bin/sh"
    )
    assert not avail2.available
    assert avail2.reason == "unsupported_version"


def test_availability_node_missing_and_available(tmp_path: Path):
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = tmp_path / "fake_node"
    fake_node.write_text("#!/bin/sh\n", encoding="utf-8")

    avail_no_node = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root), node_executable=""
    )
    assert not avail_no_node.available
    assert avail_no_node.reason == "node_missing"

    avail_ok = check_sasori_availability(
        feature_enabled=True, sasori_dir=str(root), node_executable=str(fake_node)
    )
    assert avail_ok.available
    assert avail_ok.status == "available"
    assert avail_ok.reason == ""
    assert str(root) not in str(avail_ok.to_public_dict())


def test_resolve_sasori_dir_env_overrides_config():
    assert resolve_sasori_dir({"browser": {"sasori_dir": "/opt/sasori"}}, env={}) == "/opt/sasori"
    assert (
        resolve_sasori_dir(
            {"browser": {"sasori_dir": "/opt/sasori"}},
            env={"WSCAN_SASORI_DIR": "/env/sasori"},
        )
        == "/env/sasori"
    )
    assert resolve_sasori_dir({}, env={}) == ""


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://127.0.0.1:8000/", True),
        ("http://localhost:3000/app", True),
        ("https://127.0.0.1/login", True),
        ("http://example.com/", False),
        ("https://192.168.1.10/", False),
        ("http://127.0.0.1.evil.test/", False),
        ("file:///etc/passwd", False),
        ("", False),
    ],
)
def test_is_loopback_target_url(url: str, expected: bool):
    assert is_loopback_target_url(url) is expected


def test_phase2_include_regex_matches_origin_only():
    pattern = build_phase2_include_regex("http://127.0.0.1:3000/app?x=1")
    rx = re.compile(pattern)
    assert rx.search("http://127.0.0.1:3000")
    assert rx.search("http://127.0.0.1:3000/")
    assert rx.search("http://127.0.0.1:3000/api/items")
    assert rx.search("http://127.0.0.1:3000?tab=1")
    assert not rx.search("http://127.0.0.1:30001/")
    assert not rx.search("http://127.0.0.1:3000.evil.test/")


def test_build_sasori_scan_payload_rejects_non_loopback():
    with pytest.raises(ValueError, match="non_loopback_target_rejected"):
        build_sasori_scan_payload("https://example.com/")

    payload = build_sasori_scan_payload("http://127.0.0.1:8080/home", max_depth=3)
    assert payload["crawler"]["entryPoint"] == "http://127.0.0.1:8080/home"
    assert payload["crawler"]["maxDepth"] == 3
    assert payload["crawler"]["recordCrawlGraph"] is True
    assert payload["browser"]["instances"] == 1


def test_completeness_invariants_never_false_complete():
    # failed with 0 nodes -> partial (scan_error), never complete
    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.FAILED, node_count=0)
    assert comp == "partial"
    assert "scan_error" in reasons

    # cancelled -> partial (scan_aborted)
    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.CANCELLED, node_count=5)
    assert comp == "partial"
    assert "scan_aborted" in reasons

    # completed with 0 nodes -> unknown (empty_scan)
    comp, reasons = evaluate_provider_completeness(CrawlerProviderState.COMPLETED, node_count=0)
    assert comp == "unknown"
    assert "empty_scan" in reasons

    # completed with duration exhausted -> partial
    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, duration_exhausted=True
    )
    assert comp == "partial"
    assert "scan_gaps_present" in reasons

    # completed without crawl graph -> unknown (never complete)
    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, record_crawl_graph=False
    )
    assert comp == "unknown"
    assert "crawl_graph_not_recorded" in reasons

    # completed with nodes and crawl graph -> complete
    comp, reasons = evaluate_provider_completeness(
        CrawlerProviderState.COMPLETED, node_count=3, record_crawl_graph=True
    )
    assert comp == "complete"
    assert reasons == ["scan_completed"]


def test_should_fallback_to_bfs_respects_sasori_required():
    failed = CrawlerRunResult(
        provider="sasori",
        state=CrawlerProviderState.FAILED,
        completeness="partial",
        reason="sasori_process_crashed",
    )
    timeout = CrawlerRunResult(
        provider="sasori",
        state=CrawlerProviderState.PARTIAL,
        completeness="partial",
        reason="sasori_timeout",
    )
    assert should_fallback_to_bfs(failed, sasori_required=False) is True
    assert should_fallback_to_bfs(failed, sasori_required=True) is False
    assert should_fallback_to_bfs(timeout, sasori_required=False) is True
    assert should_fallback_to_bfs(timeout, sasori_required=True) is False


def test_flag_off_and_non_loopback_and_advisor_boundary_do_not_launch(tmp_path: Path):
    root = _make_fake_sasori_dir(tmp_path, with_entry=True, sha=SASORI_PINNED_SHA)
    fake_node = tmp_path / "fake_node"
    fake_node.write_text("#!/bin/sh\n", encoding="utf-8")

    # 1. flag off -> unavailable (feature_disabled), nothing launched
    p_off = SasoriProvider(
        feature_enabled=False, sasori_dir=str(root), node_executable=str(fake_node)
    )
    res_off = asyncio.run(p_off.run("http://127.0.0.1:8000/"))
    assert res_off.state == CrawlerProviderState.UNAVAILABLE
    assert res_off.reason == "feature_disabled"
    assert res_off.fallback_provider == "playwright_bfs"
    assert res_off.completeness != "complete"

    # 2. non-loopback rejected at provider entry
    p_on = SasoriProvider(
        feature_enabled=True, sasori_dir=str(root), node_executable=str(fake_node)
    )
    res_ext = asyncio.run(p_on.run("https://example.com/"))
    assert res_ext.state == CrawlerProviderState.UNAVAILABLE
    assert res_ext.reason == "non_loopback_target_rejected"
    assert res_ext.completeness != "complete"

    # 3. advisor permission boundary denies launch
    boundary = PermissionBoundary(ExecutionProfile.ADVISOR, feature_enabled=True)
    p_adv = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=str(fake_node),
        permission_boundary=boundary,
    )
    res_adv = asyncio.run(p_adv.run("http://127.0.0.1:8000/"))
    assert res_adv.state == CrawlerProviderState.UNAVAILABLE
    assert res_adv.reason == "network_forbidden"


def test_record_provider_notes_works_without_monitor():
    class _DummyEngine:
        def __init__(self):
            self.monitor = None
            self.wave_errors: list[str] = []

        def _record_scan_note(self, note: str) -> None:
            self.wave_errors.append(note)

    eng = _DummyEngine()
    record_provider_notes(eng, ("sasori_unavailable:sasori_binary_missing", "sasori_fallback_to_bfs:sasori_binary_missing"))
    assert eng.wave_errors == [
        "sasori_unavailable:sasori_binary_missing",
        "sasori_fallback_to_bfs:sasori_binary_missing",
    ]
    assert BuiltinCrawlerProvider().check_availability().available is True
