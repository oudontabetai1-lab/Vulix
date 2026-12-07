"""Deterministic unit and regression tests for wscan.storage_ports."""
from __future__ import annotations

import json
import math
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from wscan.checkpoint import CHECKPOINT_FILENAME, CHECKPOINT_VERSION
from wscan.storage_ports import (
    ArtifactStore,
    FileArtifactStore,
    FileKnowledgeStore,
    FileRunStore,
    FileTrafficStore,
    KnowledgeStore,
    RunStore,
    StorageBundle,
    StorageConfinementError,
    StorageConsentError,
    StorageIntegrityError,
    StorageReadOnlyError,
    StorageValidationError,
    TrafficStore,
    atomic_write_bytes,
    measure_file_backend_profile,
    redact_secrets,
)


def _sample_run(run_id: str = "r-001", **overrides):
    base = {
        "project_id": "proj-alpha",
        "inspection_id": "insp-01",
        "scan_id": "scan-01",
        "run_id": run_id,
        "status": "running",
        "created_at": 1000.0,
    }
    base.update(overrides)
    return base


# 1. FileRunStore save/get/list/filter/pagination + workspace membership validation
def test_run_store_crud_filtering_and_pagination(tmp_path: Path):
    store = FileRunStore(tmp_path / "runs")
    assert isinstance(store, RunStore)

    store.save_run(_sample_run("r-001", project_id="proj-a", inspection_id="insp-1", scan_id="s-1", status="done", created_at=100.0))
    store.save_run(_sample_run("r-002", project_id="proj-a", inspection_id="insp-1", scan_id="s-2", status="running", created_at=200.0))
    store.save_run(_sample_run("r-003", project_id="proj-b", inspection_id="insp-2", scan_id="s-3", status="done", created_at=300.0))

    fetched = store.get_run("r-002")
    assert fetched is not None
    assert fetched["project_id"] == "proj-a"
    assert fetched["scan_id"] == "s-2"
    assert store.get_run("missing-id") is None

    proj_a = store.list_runs(project_id="proj-a")
    assert [r["run_id"] for r in proj_a] == ["r-001", "r-002"]

    done_only = store.list_runs(status="done")
    assert [r["run_id"] for r in done_only] == ["r-001", "r-003"]

    page = store.list_runs(limit=1, offset=1)
    assert [r["run_id"] for r in page] == ["r-002"]

    # Missing required workspace membership field fails closed
    with pytest.raises(StorageValidationError):
        store.save_run({"project_id": "proj-a", "scan_id": "s-1", "run_id": "r-bad"})


# 2. FileRunStore checkpoint round-trip aligned with CHECKPOINT_VERSION & schema_versioning
def test_run_store_checkpoint_roundtrip_and_schema_versioning(tmp_path: Path):
    store = FileRunStore(tmp_path / "runs")
    store.save_run(_sample_run("r-cp"))

    saved = store.save_checkpoint(
        "r-cp",
        {
            "version": CHECKPOINT_VERSION,
            "target_url": "https://example.invalid/app",
            "completed_units": ["u1"],
        },
    )
    assert saved["schema_id"] == "vulix.checkpoint"
    assert saved["schema_version"] == CHECKPOINT_VERSION

    loaded = store.load_checkpoint("r-cp")
    assert loaded is not None
    assert loaded["target_url"] == "https://example.invalid/app"
    assert loaded["schema_version"] == CHECKPOINT_VERSION
    assert store.load_checkpoint("r-nonexistent") is None


# 3. Atomic write & simulated crash/partial-temp-file recovery
def test_atomic_write_and_orphan_tmp_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    store = FileRunStore(tmp_path / "runs")
    store.save_run(_sample_run("r-atomic", status="initial"))

    # Leave an orphan .tmp file in runs/ to simulate prior crash
    orphan = tmp_path / "runs" / "runs" / ".tmp-orphan.tmp"
    orphan.write_text("{corrupt partial", encoding="utf-8")

    # Simulate os.replace failure during atomic_write_bytes
    def _boom(src, dst, **kwargs):
        raise OSError("simulated power loss")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="simulated power loss"):
        atomic_write_bytes(tmp_path / "runs", ("runs", "r-atomic.json"), b'{"broken": true}')

    # Original canonical file is preserved intact and new temp file was cleaned up
    monkeypatch.undo()
    rec = store.get_run("r-atomic")
    assert rec is not None
    assert rec["status"] == "initial"
    rebuilt = store.rebuild_index()
    assert rebuilt["run_ids"] == ["r-atomic"]


# 4. Parallel concurrent writers across runs/artifacts/traffic
def test_parallel_concurrent_writers_no_corruption(tmp_path: Path):
    bundle = StorageBundle.from_base_dir(tmp_path / "bundle")

    def _write_worker(idx: int):
        bundle.runs.save_run(_sample_run(f"r-conc-{idx}", scan_id=f"scan-{idx}"))
        art = bundle.artifacts.put_artifact(f"payload-{idx}".encode("utf-8"))
        bundle.traffic.append_entry(
            {"scan_id": f"scan-{idx}", "url": f"https://example.invalid/{idx}", "status_code": 200}
        )
        return art["sha256"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        hashes = list(pool.map(_write_worker, range(24)))

    assert len(bundle.runs.list_runs(limit=100)) == 24
    assert len(bundle.artifacts.list_artifacts(limit=100)) == 24
    assert len(bundle.traffic.query_entries(limit=100)) == 24
    for idx, h in enumerate(hashes):
        assert bundle.artifacts.get_artifact(h) == f"payload-{idx}".encode("utf-8")


# 5. FileArtifactStore content-addressed SHA-256 dedup & tampering detection
def test_artifact_store_dedup_and_integrity_detection(tmp_path: Path):
    store = FileArtifactStore(tmp_path / "artifacts")
    assert isinstance(store, ArtifactStore)

    m1 = store.put_artifact(b"identical-evidence-bytes", content_type="text/plain")
    m2 = store.put_artifact(b"identical-evidence-bytes", content_type="text/plain")
    assert m1["sha256"] == m2["sha256"]
    assert m1["deduplicated"] is False
    assert m2["deduplicated"] is True
    assert store.verify_artifact(m1["sha256"]) is True

    # Tamper with stored blob bytes on disk
    blob_path = tmp_path / "artifacts" / "objects" / f"{m1['sha256']}.blob"
    blob_path.write_bytes(b"tampered-evidence-bytes!")
    assert store.verify_artifact(m1["sha256"]) is False
    with pytest.raises(StorageIntegrityError):
        store.get_artifact(m1["sha256"])


# 6. read_only=True fails closed across ALL 4 stores while reads succeed
def test_read_only_mode_blocks_all_mutations_across_all_stores(tmp_path: Path):
    rw = StorageBundle.from_base_dir(tmp_path / "ro_test")
    rw.runs.save_run(_sample_run("r-ro"))
    art = rw.artifacts.put_artifact(b"hello-ro")
    rw.knowledge.put_record("k-ro", "scope-a", {"note": "ok"})
    rw.traffic.append_entry({"scan_id": "scan-01", "url": "https://example.invalid/", "status_code": 200})

    ro = StorageBundle.from_base_dir(tmp_path / "ro_test", read_only=True)
    # Reads succeed
    assert ro.runs.get_run("r-ro") is not None
    assert ro.artifacts.get_artifact(art["sha256"]) == b"hello-ro"
    assert ro.knowledge.get_record("k-ro") is not None
    assert len(ro.traffic.query_entries(scan_id="scan-01")) == 1

    # Mutations fail closed with StorageReadOnlyError
    with pytest.raises(StorageReadOnlyError):
        ro.runs.save_run(_sample_run("r-new"))
    with pytest.raises(StorageReadOnlyError):
        ro.runs.delete_run("r-ro")
    with pytest.raises(StorageReadOnlyError):
        ro.runs.prune_expired(now=999999.0, dry_run=False)
    with pytest.raises(StorageReadOnlyError):
        ro.runs.rebuild_index()
    with pytest.raises(StorageReadOnlyError):
        ro.runs.restore_from(tmp_path)
    with pytest.raises(StorageReadOnlyError):
        ro.runs.migrate_legacy_scan_dir(tmp_path, project_id="p", inspection_id="i", dry_run=False)
    with pytest.raises(StorageReadOnlyError):
        ro.artifacts.put_artifact(b"nope")
    with pytest.raises(StorageReadOnlyError):
        ro.artifacts.delete_artifact(art["sha256"])
    with pytest.raises(StorageReadOnlyError):
        ro.artifacts.prune_unreferenced([], dry_run=False)
    with pytest.raises(StorageReadOnlyError):
        ro.knowledge.put_record("k-2", "scope-a", {})
    with pytest.raises(StorageReadOnlyError):
        ro.knowledge.delete_record("k-ro")
    with pytest.raises(StorageReadOnlyError):
        ro.traffic.append_entry({"scan_id": "scan-01", "url": "https://example.invalid/"})
    with pytest.raises(StorageReadOnlyError):
        ro.traffic.delete_for_scan("scan-01")


# 7. FileTrafficStore raw consent gate, mandatory retention, and full-line redaction
def test_traffic_store_consent_gate_and_full_line_secret_redaction(tmp_path: Path):
    store = FileTrafficStore(tmp_path / "traffic")
    assert isinstance(store, TrafficStore)

    raw_entry = {
        "scan_id": "scan-sec",
        "url": "https://example.invalid/login",
        "status_code": 200,
        "request_headers": {
            "Authorization": "Bearer super-secret-jwt",
            "Cookie": "session=abc123",
            "User-Agent": "VulixTest",
        },
        "raw_request": (
            "GET /login HTTP/1.1\r\n"
            "Host: example.invalid\r\n"
            "Authorization: Bearer top-secret-token\r\n"
            "Cookie: sid=xyz789\r\n"
            "Set-Cookie: sid=xyz789; HttpOnly\r\n"
            "X-Key: sk-1234567890abcdef\r\n"
        ),
    }

    # Unconsented raw storage rejected
    with pytest.raises(StorageConsentError):
        store.append_entry(raw_entry, raw_storage_consented=False, retention_seconds=60)

    # Consented but missing retention rejected
    with pytest.raises(StorageConsentError):
        store.append_entry(raw_entry, raw_storage_consented=True, retention_seconds=None)

    # Consented with retention succeeds and redacts all secrets
    saved = store.append_entry(raw_entry, raw_storage_consented=True, retention_seconds=300)
    assert saved["request_headers"]["Authorization"] == "[REDACTED]"
    assert saved["request_headers"]["Cookie"] == "[REDACTED]"
    assert saved["request_headers"]["User-Agent"] == "VulixTest"
    assert "top-secret-token" not in saved["raw_request"]
    assert "xyz789" not in saved["raw_request"]
    assert "sk-1234567890abcdef" not in saved["raw_request"]
    assert "Host: example.invalid" in saved["raw_request"]

    # Circular reference guard in redact_secrets
    cyc: dict = {"safe": "ok"}
    cyc["self"] = cyc
    redacted = redact_secrets(cyc)
    assert redacted["self"] == "[CIRCULAR_REF]"


# 8. O_NOFOLLOW symlink & '..' traversal confinement rejection
def test_symlink_and_traversal_confinement_rejected(tmp_path: Path):
    store = FileRunStore(tmp_path / "runs")
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": true}', encoding="utf-8")

    # Traversal in ID
    with pytest.raises(StorageConfinementError):
        store.get_run("../outside")
    with pytest.raises(StorageConfinementError):
        store.get_run("sub/dir")

    # Symlink placed inside runs/ directory
    runs_dir = tmp_path / "runs" / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    link_path = runs_dir / "r-link.json"
    os.symlink(outside, link_path)

    with pytest.raises(StorageConfinementError):
        store.get_run("r-link")


# 9. prune_expired & prune_unreferenced with dry_run vs actual + quota enforcement
def test_prune_dry_run_and_quota_enforcement(tmp_path: Path):
    runs = FileRunStore(tmp_path / "runs")
    runs.save_run(_sample_run("r-old", created_at=100.0, retention_seconds=50.0))
    runs.save_run(_sample_run("r-fresh", created_at=200.0, retention_seconds=500.0))

    preview = runs.prune_expired(now=160.0, dry_run=True)
    assert preview["dry_run"] is True
    assert preview["expired_run_ids"] == ["r-old"]
    assert runs.get_run("r-old") is not None

    actual = runs.prune_expired(now=160.0, dry_run=False)
    assert actual["expired_count"] == 1
    assert runs.get_run("r-old") is None
    assert runs.get_run("r-fresh") is not None

    arts = FileArtifactStore(tmp_path / "arts")
    a1 = arts.put_artifact(b"keep-me")
    a2 = arts.put_artifact(b"drop-me")
    p_art = arts.prune_unreferenced([a1["sha256"]], dry_run=True)
    assert p_art["pruned_hashes"] == [a2["sha256"]]
    assert arts.get_artifact(a2["sha256"]) == b"drop-me"

    arts.prune_unreferenced([a1["sha256"]], dry_run=False)
    assert arts.get_artifact(a2["sha256"]) is None
    assert arts.get_artifact(a1["sha256"]) == b"keep-me"

    # Quota enforcement
    tiny = FileArtifactStore(tmp_path / "tiny", max_total_bytes=16)
    with pytest.raises(StorageValidationError, match="quota"):
        tiny.put_artifact(b"x" * 64)


# 10. rebuild_index deterministically restores full index after deleting/corrupting index.json
def test_rebuild_index_after_deletion_and_corruption(tmp_path: Path):
    store = FileRunStore(tmp_path / "runs")
    store.save_run(_sample_run("r-1"))
    store.save_run(_sample_run("r-2"))

    idx_path = tmp_path / "runs" / "index.json"
    idx_path.unlink()
    assert len(store.list_runs()) == 2  # falls back to canonical scan

    idx_path.write_text("{not valid json", encoding="utf-8")
    rebuilt = store.rebuild_index()
    assert rebuilt["rebuilt_count"] == 2
    assert rebuilt["run_ids"] == ["r-1", "r-2"]
    loaded_idx = json.loads(idx_path.read_text(encoding="utf-8"))
    assert set(loaded_idx["runs"].keys()) == {"r-1", "r-2"}


# 11. backup_to / restore_from & migrate_legacy_scan_dir (dry_run, idempotent, rollback)
def test_backup_restore_and_legacy_migration(tmp_path: Path):
    src_store = FileRunStore(tmp_path / "src_runs")
    src_store.save_run(_sample_run("r-bk"))
    src_store.save_checkpoint("r-bk", {"version": CHECKPOINT_VERSION, "target_url": "https://example.invalid"})

    backup_dir = tmp_path / "backup"
    bk = src_store.backup_to(backup_dir)
    assert bk["files_copied"] == 2

    dst_store = FileRunStore(tmp_path / "dst_runs")
    res = dst_store.restore_from(backup_dir)
    assert res["files_restored"] == 2
    assert dst_store.get_run("r-bk") is not None
    assert dst_store.load_checkpoint("r-bk")["target_url"] == "https://example.invalid"

    # Non-destructive legacy scan dir migration
    legacy_dir = tmp_path / "20260101_120000"
    legacy_dir.mkdir()
    cp_file = legacy_dir / CHECKPOINT_FILENAME
    cp_original = json.dumps({"version": CHECKPOINT_VERSION, "target_url": "https://legacy.invalid"})
    cp_file.write_text(cp_original, encoding="utf-8")

    dry = dst_store.migrate_legacy_scan_dir(
        legacy_dir, project_id="proj-legacy", inspection_id="insp-legacy", dry_run=True
    )
    assert dry["status"] == "would_migrate"
    assert dst_store.get_run(dry["run_id"]) is None

    mig1 = dst_store.migrate_legacy_scan_dir(
        legacy_dir, project_id="proj-legacy", inspection_id="insp-legacy", dry_run=False
    )
    assert mig1["status"] == "migrated"
    assert cp_file.read_text(encoding="utf-8") == cp_original  # untouched

    # Idempotent re-run
    mig2 = dst_store.migrate_legacy_scan_dir(
        legacy_dir, project_id="proj-legacy", inspection_id="insp-legacy", dry_run=False
    )
    assert mig2["status"] == "already_migrated"

    # Rollback on failure (corrupt legacy checkpoint)
    bad_legacy = tmp_path / "20260102_bad"
    bad_legacy.mkdir()
    (bad_legacy / CHECKPOINT_FILENAME).write_text("{corrupt", encoding="utf-8")
    with pytest.raises(StorageIntegrityError):
        dst_store.migrate_legacy_scan_dir(bad_legacy, project_id="proj-legacy", inspection_id="insp-legacy")
    assert dst_store.get_run("legacy-20260102_bad") is None


# 12. FileKnowledgeStore put/get/query/pagination/delete/prune
def test_knowledge_store_crud_and_prune(tmp_path: Path):
    store = FileKnowledgeStore(tmp_path / "knowledge")
    assert isinstance(store, KnowledgeStore)

    store.put_record("k-1", "app:auth", {"pattern": "csrf-token"}, retention_seconds=10.0)
    store.put_record("k-2", "app:auth", {"pattern": "jwt-header"}, retention_seconds=500.0)
    store.put_record("k-3", "app:api", {"pattern": "graphql"})

    assert store.get_record("k-1")["payload"]["pattern"] == "csrf-token"
    auth_recs = store.query_records(scope_key="app:auth", limit=1, offset=1)
    assert len(auth_recs) == 1
    assert auth_recs[0]["record_id"] == "k-2"

    assert store.delete_record("k-3") is True
    assert store.get_record("k-3") is None

    pruned = store.prune_expired(now=9999999999.0, dry_run=False)
    assert set(pruned["expired_record_ids"]) == {"k-1", "k-2"}


# 13. Strict input validation: bool-as-numeric, negative limits, invalid IDs, NaN/Inf
def test_strict_input_validation_rejects_bool_nan_inf_and_bad_ids(tmp_path: Path):
    runs = FileRunStore(tmp_path / "runs")
    traffic = FileTrafficStore(tmp_path / "traffic")

    with pytest.raises(StorageValidationError):
        runs.list_runs(limit=True)  # type: ignore[arg-type]
    with pytest.raises(StorageValidationError):
        runs.list_runs(offset=False)  # type: ignore[arg-type]
    with pytest.raises(StorageValidationError):
        runs.list_runs(limit=-1)
    with pytest.raises(StorageValidationError):
        runs.save_run(_sample_run("r-nan", created_at=math.nan))
    with pytest.raises(StorageValidationError):
        runs.save_run(_sample_run("r-inf", retention_seconds=math.inf))
    with pytest.raises(StorageValidationError):
        traffic.append_entry(
            {"scan_id": "scan-1", "url": "https://example.invalid/", "raw_request": "GET /"},
            raw_storage_consented=True,
            retention_seconds=False,  # type: ignore[arg-type]
        )
    with pytest.raises(StorageValidationError):
        runs.save_run(_sample_run("-leading-dash"))


# 14. measure_file_backend_profile produces structured latency/size metrics & recommendation
def test_measure_file_backend_profile_output(tmp_path: Path):
    bundle = StorageBundle.from_base_dir(tmp_path / "bench")
    profile = measure_file_backend_profile(bundle, num_runs=5, num_artifacts=5, num_traffic=10)

    assert profile["counts"] == {"runs": 5, "artifacts": 5, "traffic": 10}
    assert profile["total_bytes"] > 0
    assert profile["recommended_backend"] in {"file", "sqlite_wal"}
    assert "runs_write_per_op" in profile["latency_ms"]
    assert "sqlite_wal_min_runs" in profile["thresholds"]


# ---------------------------------------------------------------------------
# Regression Tests for Review Findings 1-6
# ---------------------------------------------------------------------------


# R1. Race-safe dir_fd + O_NOFOLLOW rejects symlinked intermediate dir, backup_dir, legacy_dir
def test_dir_fd_rejects_symlinked_subdir_backup_and_legacy_dirs(tmp_path: Path):
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "r-x.json").write_text('{"run_id": "r-x"}', encoding="utf-8")

    # Symlinked intermediate 'runs' directory inside store
    store_root = tmp_path / "sym_store"
    store_root.mkdir()
    os.symlink(outside_dir, store_root / "runs")
    sym_store = FileRunStore(store_root)
    with pytest.raises(StorageConfinementError):
        sym_store.get_run("r-x")
    with pytest.raises(StorageConfinementError):
        sym_store.save_run(_sample_run("r-new"))
    with pytest.raises(StorageConfinementError):
        sym_store.delete_run("r-x")

    # Symlinked backup_dir rejected
    real_store = FileRunStore(tmp_path / "real_store")
    real_store.save_run(_sample_run("r-1"))
    sym_backup = tmp_path / "sym_backup"
    os.symlink(outside_dir, sym_backup)
    with pytest.raises(StorageConfinementError):
        real_store.backup_to(sym_backup)
    with pytest.raises(StorageConfinementError):
        real_store.restore_from(sym_backup)

    # Symlinked legacy_dir rejected
    sym_legacy = tmp_path / "20260105_sym"
    os.symlink(outside_dir, sym_legacy)
    with pytest.raises(StorageConfinementError):
        real_store.migrate_legacy_scan_dir(sym_legacy, project_id="proj-a", inspection_id="insp-a")


# R2. URL query secret redaction in BOTH canonical traffic record AND index.json
def test_traffic_store_redacts_url_query_secrets_in_record_and_index(tmp_path: Path):
    store = FileTrafficStore(tmp_path / "traffic")
    saved = store.append_entry(
        {
            "scan_id": "scan-url",
            "url": "https://example.invalid/callback?token=supersecret&api_key=k999&safe=ok",
            "status_code": 200,
        }
    )
    assert "supersecret" not in saved["url"]
    assert "k999" not in saved["url"]
    assert "safe=ok" in saved["url"]

    # Verify zero occurrences on disk in BOTH canonical entry file and index.json
    entry_file = tmp_path / "traffic" / "entries" / f"{saved['entry_id']}.json"
    index_file = tmp_path / "traffic" / "index.json"
    assert "supersecret" not in entry_file.read_text(encoding="utf-8")
    assert "supersecret" not in index_file.read_text(encoding="utf-8")
    assert "k999" not in entry_file.read_text(encoding="utf-8")
    assert "k999" not in index_file.read_text(encoding="utf-8")


# R3. Strict allow_nan=False & payload validation raises StorageValidationError
def test_nested_nan_inf_circular_and_unserializable_raise_validation_error(tmp_path: Path):
    runs = FileRunStore(tmp_path / "runs")
    knowledge = FileKnowledgeStore(tmp_path / "knowledge")
    artifacts = FileArtifactStore(tmp_path / "artifacts")

    with pytest.raises(StorageValidationError):
        runs.save_run(_sample_run("r-nested-nan", extra={"score": float("nan")}))
    with pytest.raises(StorageValidationError):
        knowledge.put_record("k-inf", "scope-a", {"nested": [float("inf")]})
    with pytest.raises(StorageValidationError):
        artifacts.put_artifact({"bad_obj": object()})

    cyc: dict = {"a": 1}
    cyc["self"] = cyc
    with pytest.raises(StorageValidationError):
        knowledge.put_record("k-cyc", "scope-a", cyc)

    # Ensure nothing was written to disk
    assert runs.get_run("r-nested-nan") is None
    assert knowledge.get_record("k-inf") is None
    assert knowledge.get_record("k-cyc") is None


# R4. Migration rollback cleans up canonical run file even if index write fails
def test_migrate_legacy_scan_dir_rolls_back_on_index_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    store = FileRunStore(tmp_path / "runs")
    store.save_run(_sample_run("r-existing"))

    legacy_dir = tmp_path / "20260103_failidx"
    legacy_dir.mkdir()
    (legacy_dir / CHECKPOINT_FILENAME).write_text(
        json.dumps({"version": CHECKPOINT_VERSION, "target_url": "https://legacy.invalid"}),
        encoding="utf-8",
    )

    real_write_index = store._write_index_unlocked
    calls = {"n": 0}

    def _fail_first_index_write(runs_map):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("simulated index write failure")
        return real_write_index(runs_map)

    monkeypatch.setattr(store, "_write_index_unlocked", _fail_first_index_write)
    with pytest.raises(OSError, match="simulated index write failure"):
        store.migrate_legacy_scan_dir(legacy_dir, project_id="proj-a", inspection_id="insp-a")

    # Canonical run file was rolled back and previous index remains intact
    assert store.get_run("legacy-20260103_failidx") is None
    assert [r["run_id"] for r in store.list_runs()] == ["r-existing"]


# R5. Quota accounting includes persisted metadata and index file sizes
def test_quota_accounting_includes_metadata_and_index_sizes(tmp_path: Path):
    # A 10-byte blob alone would fit in 120 bytes, but blob + meta JSON + index.json exceeds 120 bytes.
    store = FileArtifactStore(tmp_path / "arts_quota", max_total_bytes=120)
    with pytest.raises(StorageValidationError, match="quota"):
        store.put_artifact(b"0123456789", metadata={"description": "metadata-overhead"})


# R6. Symlinked ancestor directory of store/backup/legacy roots rejected with zero writes
def test_symlinked_ancestor_roots_rejected_with_zero_writes(tmp_path: Path):
    outside = tmp_path / "outside_root"
    outside.mkdir()
    link_parent = tmp_path / "link_parent"
    os.symlink(outside, link_parent)

    # Store root under symlinked ancestor
    with pytest.raises(StorageConfinementError):
        FileRunStore(link_parent / "store")
    assert list(outside.iterdir()) == []

    # Backup dest under symlinked ancestor
    real_store = FileRunStore(tmp_path / "real_runs")
    real_store.save_run(_sample_run("r-anc"))
    with pytest.raises(StorageConfinementError):
        real_store.backup_to(link_parent / "backup")
    assert list(outside.iterdir()) == []

    # Legacy dir under symlinked ancestor
    legacy_sub = outside / "20260106_anc"
    legacy_sub.mkdir()
    with pytest.raises(StorageConfinementError):
        real_store.migrate_legacy_scan_dir(
            link_parent / "20260106_anc", project_id="proj-a", inspection_id="insp-a"
        )


# R7. Circular dict passed to FileTrafficStore.append_entry raises StorageValidationError
def test_traffic_store_rejects_circular_payload_before_redaction(tmp_path: Path):
    store = FileTrafficStore(tmp_path / "traffic")
    cyc: dict = {"scan_id": "scan-cyc", "url": "https://example.invalid/"}
    cyc["self"] = cyc
    with pytest.raises(StorageValidationError):
        store.append_entry(cyc)
    assert store.query_entries(scan_id="scan-cyc") == []


# R8. Net quota replacement accounting does not overcount when replacing larger file with smaller one
def test_net_quota_replacement_allows_shrinking_record_with_larger_index(tmp_path: Path):
    # First write a large run record, then tighten quota to current_size + 10 bytes.
    store = FileRunStore(tmp_path / "runs_net_quota")
    store.save_run(_sample_run("r-net", status="ok", extra="A" * 400))
    from wscan.storage_ports import _dir_size_bytes

    current_sz = _dir_size_bytes(store.base_dir)
    store.max_total_bytes = current_sz + 10

    # Replace with a much smaller payload but slightly longer status (index grows slightly, run shrinks a lot)
    store.save_run(_sample_run("r-net", status="completed-with-longer-status-name", extra="B"))
    assert store.get_run("r-net")["status"] == "completed-with-longer-status-name"
