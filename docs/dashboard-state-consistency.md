# Dashboard State Consistency & Start-Scan Handshake Contract

This document defines the canonical truth-source mapping, scan-launch handshake contract, monotonic event cursor rules, and completion classification rules for the Vulix `/app` dashboard.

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
