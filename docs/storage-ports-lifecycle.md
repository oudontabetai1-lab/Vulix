# Storage Ports & Data Lifecycle

検査単位のノート・会話・観測・レビューも `KnowledgeStore` の lifecycle を使います。
API、認証領域、保有期限とエクスポートの範囲は [検査メモリ](assessment-memory.md) を参照してください。

This document specifies Vulix's storage port protocols (`RunStore`, `ArtifactStore`, `KnowledgeStore`, `TrafficStore`), the default stdlib-only file-backed implementation (`wscan/storage_ports.py`), and the data lifecycle and backend selection criteria.

## 1. Data Inventory

| Category | Canonical Source Module | Owner | Readers | Sensitivity | Default Retention |
|---|---|---|---|---|---|
| Run metadata & workspace membership | `wscan/storage_ports.py` (`FileRunStore`) | Scan runtime | Dashboard, CLI, Report generator | Internal | Configurable (`retention_seconds`) |
| Resumable scan checkpoints | `wscan/checkpoint.py` + `wscan/schema_versioning.py` | Scan engine | Resume loader, Dashboard | Internal (canonical `wscan.checkpoint.save_checkpoint` redacts secrets; `FileRunStore.save_checkpoint` delegates schema validation/migration to `wscan.schema_versioning`) | Tied to parent run |
| Content-addressed artifacts (reports, evidence blobs) | `wscan/storage_ports.py` (`FileArtifactStore`) | Report / Evidence platform | Dashboard, Export, Auditors | Internal to Confidential | Retained while referenced; pruned via `prune_unreferenced` |
| Structured knowledge / observations | `wscan/storage_ports.py` (`FileKnowledgeStore`) | Planner / Agent / Probe ledger (`wscan/probe_ledger.py`) | Planner, Agent, Triage | Internal | Configurable (`retention_seconds`) |
| HTTP traffic summaries & consented raw captures | `wscan/storage_ports.py` (`FileTrafficStore`), `wscan/request_logger.py` | Network capture / Traffic logger | Evidence viewer, Diff/Replay | Confidential (credentials redacted) | Mandatory `retention_seconds > 0` for raw captures |

## 2. Storage Protocols

All four ports are defined as `@runtime_checkable` `typing.Protocol` interfaces in `wscan/storage_ports.py`:

- **`RunStore`**: Persists run metadata (`project_id`, `inspection_id`, `scan_id`, `run_id`, `status`, `schema_set`, `retention_seconds`, `created_at`), supports filtered/paginated `list_runs`, checkpoint round-trips (`save_checkpoint` / `load_checkpoint` delegating to `wscan.schema_versioning.SchemaMigrator`), `delete_run`, `prune_expired`, `rebuild_index`, `backup_to` / `restore_from`, and non-destructive `migrate_legacy_scan_dir`.
- **`ArtifactStore`**: Content-addressed storage keyed by lowercase 64-char SHA-256 hex digest (`put_artifact`, `get_artifact`, `verify_artifact`, `list_artifacts`, `delete_artifact`, `prune_unreferenced`). Every `get_artifact` re-hashes the stored bytes and raises `StorageIntegrityError` on tampering or corruption.
- **`KnowledgeStore`**: Stores scoped structured records (`put_record`, `get_record`, `query_records`, `delete_record`, `prune_expired`).
- **`TrafficStore`**: Appends and queries HTTP traffic summaries or consented raw captures (`append_entry`, `query_entries`, `prune_expired`, `delete_for_scan`).

## 3. FileBackend Semantics

- **Atomicity & Crash Recovery**: Writes go to a temporary `.tmp-*.tmp` file in the same directory, call `flush()` and `os.fsync()`, and commit via `os.replace()`. Orphan `.tmp` files are removed on error and ignored during canonical scans.
- **Path Confinement (`dir_fd` + `O_NOFOLLOW`)**: Every path component is validated against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (rejecting `..`, `/`, `\`, and null bytes). All reads, atomic writes (`O_CREAT | O_EXCL | O_NOFOLLOW` + `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`), and deletions walk directories step-by-step via `dir_fd` with `O_NOFOLLOW | O_DIRECTORY`, rejecting symbolic links or escapes with `StorageConfinementError`.
- **Concurrency**: Each store guards mutations and index updates with a per-store `threading.RLock`.
- **Derived Index Separation**: `index.json` is strictly derived from canonical per-item files (`runs/*.json`, `meta/*.json`, `records/*.json`, `entries/*.json`). Deleting or corrupting `index.json` does not lose data; `rebuild_index()` deterministically reconstructs it.
- **Read-Only Mode**: Constructing any store (or `StorageBundle.from_base_dir(..., read_only=True)`) fails closed with `StorageReadOnlyError` on any mutating operation (`save_*`, `put_*`, `append_*`, `delete_*`, non-dry-run `prune_*`, `rebuild_index`, `restore_from`, non-dry-run `migrate_legacy_scan_dir`) while allowing reads and verification.
- **Quota Enforcement**: Setting `max_total_bytes` rejects writes that would exceed the configured byte budget with `StorageValidationError`.
- **State Paths & Retention Integration**: `wscan.state_paths.storage_root_dir()` resolves the writable storage root (`WSCAN_STATE_DIR` > source checkout `config/` > `$XDG_STATE_HOME/vulix` > `~/.local/state/vulix`), and `StorageBundle.from_state_paths()` binds all four stores under that root. `RetentionPolicy.from_mapping(...)` parses `retention_days`, `retention_max_scans`, `retention_max_bytes`, `ws_queue_limit`, `event_history_limit`, and `ws_send_timeout_seconds` with backward-compatible `.get()` defaults. `FileTrafficStore.prune_to_max_bytes()` and `StorageBundle.enforce_retention()` prune oldest excess/expired entries explicitly and return pruned counts (never silently discarding persistent evidence).

## 4. Raw Traffic Consent & Secret Redaction

`FileTrafficStore.append_entry` enforces a fail-closed privacy gate:

1. If any raw field (`raw_request`, `raw_response`, `request_headers`, `response_headers`, `request_body`, `response_body`) is present:
   - `raw_storage_consented=True` is mandatory; otherwise `StorageConsentError` is raised.
   - `retention_seconds > 0` (finite, non-boolean) is mandatory; otherwise `StorageConsentError` is raised.
2. Before persistence, `redact_url_secrets()` redacts sensitive URL query parameters (`token`, `access_token`, `api_key`, `secret`, `password`, `sig`, etc.) and embedded userinfo in both canonical traffic records and `index.json`, and `redact_secrets()` recursively traverses nested dicts, lists, tuples, and strings (with cycle detection) to redact sensitive keys (`Authorization`, `Cookie`, `Set-Cookie`, `password`, `token`, `api_key`, `secret`, etc.) and full lines matching sensitive headers or token prefixes (`Bearer `, `sk-`, `AIza`).

## 5. Workspace Membership & Legacy Migration

- Every run record requires valid `project_id`, `inspection_id`, `scan_id`, and `run_id`.
- `FileRunStore.migrate_legacy_scan_dir(legacy_dir, project_id=..., inspection_id=..., dry_run=...)` imports a legacy `output/<scan_id>` directory non-destructively (original files are never modified or deleted).
- Migration is idempotent (re-running returns `status="already_migrated"`), supports `dry_run=True` preview, and rolls back the created run record if checkpoint migration fails.

## 6. Backend Selection Thresholds

`measure_file_backend_profile(bundle, ...)` benchmarks write/list latency and storage footprint and evaluates switch criteria:

| Backend Tier | Recommended Workload | Switch Threshold |
|---|---|---|
| **FileBackend (default)** | Local CLI, single-operator dashboard, small-to-medium workspaces | `< 1,000` runs, `< 10,000` traffic entries, list latency `< 50 ms`, artifacts `< 1 GiB` |
| **SQLite WAL (metadata)** | High-concurrency local dashboard, large run/traffic history | `>= 1,000` runs OR `>= 10,000` traffic entries OR list latency `>= 50 ms` |
| **PostgreSQL + Object Storage (S3/GCS)** | Multi-node team deployments, centralized retention & audit | Multi-host writers OR artifact footprint `>= 1 GiB` |

## 7. Measured Load Profile & Large-Scale Estimates

> **Scope note (Live scan/UI wiring status)**:
> - **Not used by live scan execution**: Live scans (`wscan/engine.py`, `wscan/request_logger.py`, `main.py`) do **not** write to `FileRunStore` or `FileTrafficStore`; they write directly to `output/<scan_id>/` (`evidence.json`, `http_requests.jsonl`, `checkpoint.json`). On the dashboard side, `StorageBundle` (`wscan/monitor.py`) is only used for optional read-only Knowledge/observation lookups (`wscan/knowledge_task_views.py`) and for enforcing retention limits during scan pruning (`wscan/monitor.py`, `storage_bundle().enforce_retention(...)` when the storage root exists), while `FileKnowledgeStore` is used directly by `wscan/assessment_memory_api.py`. Therefore, the `FileRunStore` / `FileTrafficStore` write latencies below (e.g., 77.6 ms/op at 10,000 traffic entries) do **not** apply to current user scans; they represent the profile of `FileBackend` before wiring scan writes into these stores.
> - **Active live UI/API paths**: `evidence.json` read/write and Knowledge projection (`load_scan_observation_data` + `project_knowledge_view`, Section 7.4) **are** executed on the current dashboard paths (`GET /api/v1/scans/{scan_id}/findings` and `GET /api/v1/scans/{scan_id}/knowledge-view`).

### 7.1 Measurement Environment & Re-Run Procedure

- **OS**: Darwin 25.6.0 (`arm64`)
- **CPU**: Apple M4 (10 cores)
- **Python**: 3.12.7
- **Storage**: Local SSD (temporary directories only; deleted automatically on exit; no network access)
- **Re-run command**:

```bash
python3 scripts/benchmark_storage_load.py --json
```

`scripts/benchmark_storage_load.py` executes `measure_file_backend_profile` directly for `runs` (`100`, `1,000`) and `traffic` (`1,000`) across 3 trials each. Because `FileRunStore.save_run` (`wscan/storage_ports.py`) and `FileTrafficStore.append_entry` (`wscan/storage_ports.py`) reload, re-encode, and atomically `fsync` the entire `index.json` on every write (`O(N)` per write, `O(N^2)` cumulative), larger scales (`runs=5,000`, `traffic=10,000`, `traffic=50,000`) are seeded with canonical per-item JSON files and `index.json` first, then measured for single incremental write latency (`save_run` / `append_entry`) and read/list latency across 5 trials (3 trials for full 50,000-file `query_entries`).

### 7.2 `FileRunStore` (`runs`: 100 / 1,000 / 5,000)

| Runs (`N`) | Measurement Mode | Cumulative Write Median / p95 | Single `save_run` at `N` Median / p95 | `list_runs(limit=100)` Median / p95 | `list_runs(limit=N)` Median / p95 | `runs/` Footprint (`index.json`) |
|---:|---|---:|---:|---:|---:|---:|
| 100 | `measure_file_backend_profile` (3 trials; ops 5 trials) | 101.9 ms / 127.6 ms | 1.42 ms / 1.49 ms | 0.39 ms / 0.41 ms | 0.39 ms / 0.41 ms | 89.9 KB (31.7 KB) |
| 1,000 | `measure_file_backend_profile` (3 trials; ops 5 trials) | 5,023.0 ms / 5,030.5 ms | 9.44 ms / 9.53 ms | 1.30 ms / 1.33 ms | 3.36 ms / 3.39 ms | 864.6 KB (305.6 KB) |
| 5,000 | Seeded + `rebuild_index` (420.1 ms; ops 5 trials) | ~110 s (extrapolated) | 44.19 ms / 44.38 ms | 4.75 ms / 4.80 ms | 15.93 ms / 16.02 ms | 2.73 MB (1.50 MB) |

### 7.3 `FileTrafficStore` (`traffic`: 1,000 / 10,000 / 50,000)

| Traffic Entries (`N`) | Measurement Mode | Cumulative Write Median / p95 | Single `append_entry` at `N` Median / p95 | `query_entries(limit=100)` Median / p95 | `query_entries(limit=N)` Median / p95 | `traffic/` Footprint (`index.json`) |
|---:|---|---:|---:|---:|---:|---:|
| 1,000 | `measure_file_backend_profile` (3 trials; ops 5 trials) | 4,369.7 ms / 4,397.5 ms | 8.13 ms / 8.45 ms | 8.02 ms / 8.56 ms | 72.17 ms / 76.08 ms | 569.0 KB (289.6 KB) |
| 10,000 | Seeded + index (ops 5 trials) | ~390 s (extrapolated) | 77.62 ms / 79.37 ms | 15.42 ms / 16.28 ms | 773.27 ms / 799.53 ms | 4.96 MB (2.68 MB) |
| 50,000 | Seeded + index (ops 5 trials; full query 3 trials) | ~10,300 s (extrapolated) | 414.90 ms / 419.85 ms | 50.55 ms / 54.70 ms | 4,302.63 ms / 4,400.95 ms | 24.87 MB (13.43 MB) |

### 7.4 `evidence.json` & Knowledge Projection (`Findings`: 100 / 1,000 / 10,000)

Measured via `evidence.json` JSON read + `finding_dict_confirmed` (exact path of `GET /api/v1/scans/{scan_id}/findings`) and `load_scan_observation_data` + `project_knowledge_view` (exact path of `GET /api/v1/scans/{scan_id}/knowledge-view`), 5 trials each:

| Findings (`N`) | `evidence.json` Size | `evidence.json` Write Median / p95 | `evidence.json` Read Median / p95 | `load_scan_observation_data` Median / p95 | `project_knowledge_view` Median / p95 | Projected Entities / Edges / Truncated / Response Size |
|---:|---:|---:|---:|---:|---:|---|
| 100 | 33.6 KB | 0.23 ms / 0.50 ms | 0.14 ms / 0.31 ms | 0.17 ms / 0.24 ms | 10.89 ms / 11.12 ms | 140 / 120 / `false` / 172.1 KB |
| 1,000 | 338.7 KB | 1.46 ms / 1.49 ms | 1.32 ms / 1.52 ms | 0.99 ms / 1.23 ms | 115.61 ms / 138.67 ms | 1,400 / 1,200 / `false` / 1.73 MB |
| 10,000 | 3.37 MB | 11.84 ms / 12.32 ms | 11.50 ms / 11.85 ms | 9.77 ms / 10.43 ms | 1,085.26 ms / 1,154.40 ms | 2,000 / 1,500 / `true` / 2.48 MB |

### 7.5 Large-Scale Capacity & Latency Estimates

- **Runs**: ~546–865 bytes/run on disk depending on compact vs formatted JSON (`index.json` ~300 bytes/run). `list_runs` scales linearly with `index.json` (~3.2 ms per 1,000 runs for full list, ~1 ms per 1,000 runs for `limit=100`). However, each `save_run` scales linearly with total run count (~9 ms per 1,000 existing runs), so 10,000 runs reaches ~90 ms per write and ~5.5–8.6 MB on disk.
- **Traffic (summary entries)**: ~500 bytes/entry on disk (`index.json` ~268 bytes/entry). With consented raw captures (e.g., 4–16 KB/entry), 50,000 entries expands from ~25 MB to ~220–820 MB. Single `append_entry` scales at ~8.2 ms per 1,000 existing entries (~415 ms/op at 50,000 entries, or ~2.4 writes/sec), while `query_entries` opens each returned entry file individually (~0.08 ms/returned file, plus `index.json` parse ~0.9 ms per 1,000 entries).
- **Evidence (`evidence.json`)**: ~337 bytes/finding for compact findings (~3.4 MB at 10,000 findings; ~34 MB at 100,000 findings). Full-file JSON read/write remains fast up to 10,000 findings (~11.5 ms), but memory and serialization scale linearly with file size.
- **Knowledge Projection (`project_knowledge_view`)**: Scales linearly with input findings at ~0.11 ms/finding (~115 ms at 1,000 findings, ~1.09 s at 10,000 findings). Output is capped at `_MAX_ENTITIES = 2000` and `_MAX_EDGES = 5000` (`wscan/knowledge_task_views.py`), capping serialized JSON around ~2.5 MB while truncating excess entities (`truncated: true`).

### 7.6 Alignment with Current Switch Thresholds & Proposed Adjustments

Comparing Section 6's thresholds against the measurements reveals three concrete gaps (thresholds in `wscan/storage_ports.py` are **not** modified by this document). Items 1 and 2 are **decisions to settle before wiring `FileRunStore` / `FileTrafficStore` into live scan execution paths**; Item 3 applies directly to the active Knowledge projection path:

1. **Missing write-latency trigger (`O(N^2)` index rewrite cliff)**: `measure_file_backend_profile` currently checks `runs_list >= 50 ms`, which is still only 15.9 ms even at 5,000 runs. Meanwhile, per-op write latency degrades much earlier: `FileTrafficStore.append_entry` reaches **77.6 ms/op** at 10,000 entries (~13 writes/sec) and **414.9 ms/op** at 50,000 entries.
   - **Proposal**: Add a write-latency switch criterion (`single_write_p95 >= 20 ms` or `traffic_write_per_op >= 10 ms`) and lower `sqlite_wal_min_traffic_entries` from `10,000` to **`2,500`** (where per-op append crosses ~20 ms and cumulative sequential append crosses ~25 s).
2. **`query_entries` pagination vs full-scan list latency**: `list_runs(limit=100)` stays under 5 ms at 5,000 runs, and `query_entries(limit=100)` crosses 50 ms around 50,000 entries (50.5 ms). In contrast, unpaginated `query_entries(limit=N)` already crosses 50 ms at **1,000 entries (72.2 ms)** because it opens every entry file.
   - **Proposal**: Keep `sqlite_wal_min_runs = 1,000` and keep the `50 ms` list-latency criterion explicitly scoped to paginated UI reads (`limit=100`), while banning unpaginated `query_entries` in UI paths.
3. **Knowledge projection CPU/payload ceiling**: Even when `evidence.json` I/O is ~11.5 ms, `project_knowledge_view` crosses **115 ms at 1,000 findings** and **1.09 s at 10,000 findings** with truncation.
   - **Proposal**: Add a projection-tier threshold (`findings >= 1,000` or `project_knowledge_view p95 >= 100 ms`) to trigger cached/pre-computed knowledge snapshots rather than re-projecting from `evidence.json` on every request.
