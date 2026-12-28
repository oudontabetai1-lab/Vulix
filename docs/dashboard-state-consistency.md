# Dashboard State Consistency & Start-Scan Handshake Contract

This document defines the canonical truth-source mapping, scan-launch handshake contract, monotonic event cursor rules, and completion classification rules for the Vulix `/app` dashboard.

Normal scans started from the dashboard or `scan` CLI also record Prepare, Discover, Explore,
Validate and Finalize visits. `scan_snapshot.data.phase_execution` contains their committed
read-only projection; live `phase_execution` events carry the same projection after a phase commit.
`GET /api/v1/scans/{scan_id}/execution` returns `{"phase_execution": ...}` under the same
authentication rules as the other scan endpoints, with `Cache-Control: no-store`.
Reading this endpoint, reconnecting or reloading does not start, resume or control a scan.

The projection declares `recording_only: true`. It records phase visits, without recording
action counts or proving Full coverage: these remain `null` or `unknown`. A finished scan can
therefore have `observed_status: "done"` alongside phase `status: "partial"` and unknown coverage.
The existing scan status and exit code retain their meanings. Saved histories without phase
metadata return `availability: "legacy"` and `status: "unknown"`. Disabled checkpoints,
unavailable phase storage and Agent/Hybrid scans return `availability: "unsupported"` with
a reason code. A failed phase record stays unsupported for the rest of the scan and during
resume; ordinary checkpoint work remains the source for resuming already completed work.
Recording state lives only in that scan's `checkpoint.json`; recording creates no lineage
control files. Its `.phase-recording.lock` is internal, excluded from downloads and request
path inputs, and removed with the scan directory. Resuming starts a fresh phase history,
records the source scan ID and `recording_history_inherited: false`, and preserves ordinary
checkpoint work. A stopped writer with a saved running state returns unsupported/unknown
with `phase_writer_interrupted`; reads never repair saved state. Corrupt metadata returns
`phase_history_unreadable`, rather than legacy. Deleted scans return 404.
These additions do not introduce depth selection, phase controls or new screen behavior.

---

## 1. Truth-Source Mapping Table

Every dashboard display item derives from a single authoritative backend or artifact field and follows fail-closed rules when live data is stale, partial, or unavailable.

| UI Display Item | Backend / Artifact Source | API / WS Field | Frontend Consumer | Stale / Partial / Unknown Rule |
|---|---|---|---|---|
| **Active Scan Identity** | `MonitorServer.api_scan_id` / `ScanEngine.output_dir` | WS envelope `scan_id`, `/api/v1/scan/status` `scan_id`, `/api/v1/scans` `scans[].id` | `state-consistency.js` (`normalizeScanId`), `app-entry.js`, `event-stream.js` | Reject empty, `—`, or unsafe IDs; cross-scan events (`event.scan_id !== activeScanId`) are dropped without mutating state. |
| **Execution State** | `MonitorServer._api_scan_status` & `wscan.terminal_outcome` | WS `scan_snapshot.data.status` / `terminal_outcome`, `scan_complete.data.status`, `/api/v1/scan/status` `status` | `scan-presentation.js` (`deriveExecState`), `state-consistency.js` (`classifyCanonicalProgress`) | Never inferred from connection state; `incomplete`, `partial`, `aborted`, and `failed` remain non-success states. |
| **Connection State** | Active WebSocket transport (`/ws`) | `EventStreamClient` (`connected`, `reconnecting`, `authRequired`, close code `4401`) | `scan-presentation.js` (`deriveConnectionState`), `app-entry.js` (`refreshStreamBadges`) | Kept independent of `scanState`; close `4401` transitions to `auth_required` and stops reconnect loops. |
| **Stream Freshness** | Monotonic event arrival timestamp vs wall clock | `_lastEventAt` (`vulix:scan-context` `last_event_at`) | `scan-presentation.js` (`deriveFreshness`) | Terminal states render `snapshot`; live states without events for `>= 30s` or while disconnected render `stale`; initial no-event state renders `unknown`. |
| **Plan Completion (%)** | `MonitorServer.api_progress` / `EtaEstimator` | WS `progress.data.{current,total,total_known}`, `eta.progress_percent` | `state-consistency.js` (`classifyCanonicalProgress`), `app-entry.js` (`renderScanStatusBar`), `scan-presentation.js` (`describeProgress`) | Emits `{ mode: 'indeterminate', percent: null }` when denominator is missing, `<= 0`, boolean, non-finite, or `total_known === false`, or when any pending/failure count field is invalid (`completionState: 'invalid_progress'`). Never fabricated from request/URL/finding counts; capped at `99.9%` until verified completion. |
| **Activity Volume** | `MonitorServer` counters & `http_requests.jsonl` | WS `request`, `page_start`, `payload_test`, `finding`, `scan_snapshot.data.{page_count,check_counts,findings_count}` | `state-consistency.js` (`createMonotonicScanStateGuard`), `monitor-module.js`, `app-entry.js` | Tracked strictly as monotonic/deduplicated volume counters; never divided to synthesize a completion percentage. |
| **ETA & Uncertainty** | `MonitorServer.get_eta_estimate()` | WS `progress.data.eta` / `scan_snapshot.data.eta` (`eta_seconds`, `confidence`, `status_label`, `reason_code`, `eta_range_seconds`) | `app-entry.js` (`renderScanStatusBar`), `dashboard.html` (`extractServerEta`) | Freezes on `paused`; displays calibrating/indeterminate labels honestly when samples or denominators are insufficient. |
| **Findings Count & Zero-Finding Disposition** | `MonitorServer.api_findings` / `output/<id>/evidence.json` | WS `finding`, `finding_update`, `scan_complete`, `/api/v1/scans/<id>/findings` | `state-consistency.js` (`classifyCanonicalProgress`), `findings-module.js`, `history-labels.js` | Distinguishes `zero_findings_completed` (`status === 'done'` with zero pending/skipped/failed/gap work) from `partial`, `skipped`, `blocked`, `unexecuted`, and `unknown`. Corrupt/missing `evidence.json` yields `findings_count: null`. |
| **Operator Control State (`pause` / `resume` / `stop`)** | `MonitorServer._scan_paused` / `scan_abort_event` | Outgoing WS `intervention`; incoming `intervention_state.data.paused`, `status` (`aborting` / `aborted`) | Exported helper: `state-consistency.js` (`createControlStateTracker`, `classifyCanonicalProgress`) | Requested control action (`pendingControl`) stays separate from backend-confirmed `scanState` until acknowledged by server event or snapshot. (`createControlStateTracker` is exported for control surfaces; `classifyCanonicalProgress` is wired in `app-entry.js` `renderScanStatusBar`.) |
| **Crawl Graph Completeness** | `wscan.crawl_graph.project_crawl_graph` / `evidence.json` | `/api/v1/scan/crawl-graph`, `/api/v1/scans/<id>/crawl-graph` (`completeness`, `completeness_reasons`) | `crawl-module.js` | Displayed as crawl completeness (`complete` / `partial` / `unknown`), never conflated with overall scan execution state. |

---

## 2. Start-Scan Handshake Contract

Scan submission is governed by `createStartScanHandshake` in `templates/ui/state-consistency.js` and wired into `templates/ui/setup-module.js` and `templates/ui/app-entry.js`.

### 2.1 Explicit State Machine

```
idle ──(beginRequest)──► start_requested ──┬──(accept + valid scanId)──► accepted
  ▲                                        ├──(401/403/409/422 / WS scan_rejected)──► rejected
  │                                        ├──(5xx / transport error / missing scanId)──► failed
  │                                        ├──(deadline exceeded)──► timeout
  └────────(reset / retry)─────────────────┴──(WS closed / offline)──► disconnected
```

### 2.2 Invariants

1. **Single In-Flight Lock**: While `isInFlight()` (`state === 'start_requested'`), duplicate clicks or repeated `startScan` invocations are rejected immediately (`blockedReason: 'duplicate_in_flight'`).
2. **Backend-Gated Navigation**: The UI never transitions to `accepted` or navigates to `#/monitor` (`#/monitor?scan=<scanId>`) until the backend explicitly confirms acceptance (`POST /api/v1/scan` returning `status: "accepted"` with a valid `scan_id`, or WebSocket `scan_started` echoing matching `_client_nonce` and `scan_id`).
3. **Fail-Closed Setup Retention**: On HTTP `401` / `403` / `409` / `422` / `500`, WebSocket `scan_rejected`, closed socket (`disconnected`), or `timeout`, the view stays on `#/setup`, clears the in-flight lock so retry is possible when appropriate, and renders redacted diagnostic text via `textContent`.
4. **Diagnostic Secret Redaction**: `redactDiagnosticText` strips URL userinfo, `Bearer`/`Basic` credentials, `Cookie`/`Set-Cookie`/`Authorization` headers, and sensitive `key=value` pairs before storing or displaying any error reason.

---

## 3. Monotonic Sequence, Deduplication & Snapshot Resync Rules

`createMonotonicScanStateGuard` (`templates/ui/state-consistency.js`) and `CursorProjection` (`templates/ui/event-stream.js`) enforce strict event ordering:

1. **Strict Type Validation**: `sequence` must be a non-negative safe integer (`typeof seq === 'number' && Number.isSafeInteger(seq) && seq >= 0`). Booleans, `NaN`, `Infinity`, floats, strings, negative numbers, and `__proto__`/`constructor`/`prototype` keys are rejected fail-closed (`droppedInvalid`).
2. **Cross-Scan Isolation**: When `activeScanId` is bound, any non-bootstrap event carrying a different `scanId` / `scan_id` is dropped (`droppedCrossScan`), preventing background or prior-scan traffic from polluting the current view.
3. **Monotonicity**: Events with `sequence <= lastSequence` or `planVersion < currentPlanVersion` are dropped (`droppedOutOfOrder`), ensuring progress and phase state never roll backward.
4. **Bounded Event-ID Deduplication**: Seen `eventId` / `event_id` tokens are tracked in a bounded FIFO window (default `512` entries). Retried or duplicate worker emissions are dropped (`droppedDuplicate`) so requests, probes, and findings are never double-counted.
5. **Gap Detection & Atomic Snapshot Resync**: When `sequence > lastSequence + 1` (or `sequence > 1` on initial stream without prior cursor), the guard sets `needsResync = true` (`action: 'resync_required'` / `reconnect_on_gap`) without advancing `lastSequence`. Applying `scan_snapshot` via `applySnapshot(snapshot)` atomically replaces `activeScanId`, `lastSequence`, `planVersion`, activity counters, and deduplication state while clearing `needsResync`, leaving zero residue from previous scans.

---

## 4. Per-Screen Display ↔ Truth-Source Map

Every `/app` screen that is opened with `?scan=<id>` also shows the shared status bar (`#scanContext`). The bar is the only place that renders live execution state, phase, progress, ETA, connection and freshness, so those values cannot diverge between screens. The screen bodies below are REST snapshots taken when the screen mounts (or when the user presses the screen's refresh button).

| Screen | Displayed value | Truth source | Update trigger | Stale / not-final handling |
|---|---|---|---|---|
| **All screens with a scan** (status bar) | scan id, execution state, phase, progress %, plan basis (`processed n / total unit`), ETA, connection, freshness, last update | WS `scan_snapshot` + live events inside the Monitor iframe → `vulix:scan-context` postMessage (`publishAppScanContext`) | every accepted event; freshness re-evaluated every 2 s | `deriveFreshness` → `stale` when disconnected or no event for 30 s; then `deriveResyncPrompt` marks the bar `data-stale="true"` (progress/phase/ETA rendered as not final) and shows the **↻ 再同期** button. Not offered for `auth_required` (re-login is needed) or terminal `snapshot`. |
| **Portal** | current scan status / id / target | `GET /api/v1/scan/status` | mount, **更新** button | shows `HH:MM:SS 時点の値`; when the scan is running, adds that the value is re-fetched with 更新 |
| **Portal / History** | scan rows: id, start time, target, findings count, status | `GET /api/v1/scans` (`scans[].findings_count`, `partial`, `status`) | mount, 更新 button | same fetched-at note; counts of running/partial scans carry `件（実行中・途中）` / `件（途中）`; missing counts show `未取得` (never `0`) |
| **Monitor** | event log, URL list, findings panel, carrier coverage | WS events after `createMonotonicScanStateGuard` / `CursorProjection` (dedupe, cross-scan drop, gap → resync) | each event | sequence gap → `reconnect_on_gap` → fresh `scan_snapshot` replaces state atomically |
| **Findings** | finding list, count, severity, verification state | `GET /api/v1/scans/<id>/findings` | mount, ↻ 更新 | REST snapshot; while the scan runs, the status bar carries freshness and resync |
| **Crawl** | crawl graph, completeness (`complete` / `partial` / `unknown`) | `GET /api/v1/scans/<id>/crawl-graph` (or `/api/v1/scan/crawl-graph` for the live scan) | mount, 更新 | completeness is shown as crawl completeness, never as scan completion |
| **Traffic** | request rows (latest 500) | `GET /api/v1/scans/<id>/traffic?limit=500` | mount | bounded window; not a total request count |
| **Agent Skills** | skill catalogue, capability manifest | `GET /api/agent-skills`, `GET /api/capability-manifest` | mount | static declarations; never shown as runtime coverage |
| **Settings** | saved and effective settings | `GET /api/v1/settings`, `/api/v1/settings/effective` | mount, ↻ 更新 | not scan state |

### 4.1 Shared definitions

These definitions are shared by every screen and are checked by `tests/test_ui_cross_screen_contract.py`:

- **requests** – accepted `request` events (deduplicated by `event_id`), or `requests_count` from the latest `scan_snapshot`. Activity volume only; never a completion ratio.
- **findings** – accepted `finding` events, or `findings_count` from the snapshot / `GET /api/v1/scans`. History and Portal render it with the same `knownCount` helper (`未取得` when absent).
- **phase** – latest `phase` from the snapshot or a later accepted event.
- **coverage (plan progress)** – `progress.current / progress.total` in the reported unit, classified by `classifyCanonicalProgress`. `total_known === false` or a missing denominator yields `indeterminate` with no percentage on every screen.

### 4.2 Causes of mismatch and where they are absorbed

| Cause | Example | Absorbed by |
|---|---|---|
| **Delay** | no event for 30 s while still connected | `deriveFreshness` → `stale`; resync button |
| **Lost events** | a gap in `sequence` | guard `resync_required` → reconnect → `scan_snapshot` |
| **Out-of-order events** | `sequence <= lastSequence`, older `plan_version` | dropped (`droppedOutOfOrder`) |
| **Duplicates / double counting** | worker retry re-emits the same `event_id` | bounded dedupe window (`droppedDuplicate`) |
| **Other scan mixed in** | events of a previous or background scan | cross-scan drop; the status bar switches to `snapshot` when the stream moves to another scan |
| **Reconnect** | socket closed or `reconnecting` | connection badge + `stale`; reconnect delivers a snapshot that replaces counters |
| **Point-in-time REST data** | History count of a running scan | fetched-at note and 更新 button |
| **Login expired** | close code `4401` | `auth_required`; resync is not offered, re-login is required |

### 4.3 Known gaps

- `vulix:scan-counts` (sidebar count badges) has a consumer in `app-entry.js` but no producer in the Monitor document, and the scan context does not carry counts; the sidebar badges are not a live source of truth.
- A wire-level stale state caused by a backend version mismatch (`backend_version_*`) does not reconnect and is not forwarded to `/app`; the status bar only sees it as missing events (`stale` after 30 s).
- Auditing against the timeline of a real fixture scan is not covered here.
