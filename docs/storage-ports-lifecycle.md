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
