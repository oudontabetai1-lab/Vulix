"""Deterministic Node-backed contract and integration tests for UI state consistency & start-scan handshake."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

from wscan.settings_schema import build_settings_schema

ROOT = Path(__file__).resolve().parents[1]
STATE_CONSISTENCY_JS = ROOT / "templates" / "ui" / "state-consistency.js"
SETUP_MODULE_JS = ROOT / "templates" / "ui" / "setup-module.js"
EVENT_STREAM_JS = ROOT / "templates" / "ui" / "event-stream.js"
APP_HTML = ROOT / "templates" / "app.html"
DASHBOARD_HTML = ROOT / "templates" / "dashboard.html"
CONTRACT_DOC = ROOT / "docs" / "dashboard-state-consistency.md"


def _exec_node(script: str) -> dict:
    node = shutil.which("node")
    assert node, "Node.js is required for UI state consistency unit tests"
    proc = subprocess.run(
        [node, "-"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(proc.stdout)


def test_01_start_scan_handshake_stays_on_setup_until_backend_acceptance():
    """1. Start-scan handshake stays on Setup on WS-closed / 401 / 403 / 409 / 422 / 500 / timeout / rejected
    and navigates to #/monitor?scan=<id> ONLY after explicit backend acceptance."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const h = sc.createStartScanHandshake();

        const outcomes = [];

        // WS closed on begin
        outcomes.push(h.beginRequest({ wsConnected: false }));

        // 401 unauthorized
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject({ status: 401, message: 'Unauthorized Bearer mySecretJwt123' }));

        // 403 scope forbidden
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject({ status: 403, message: 'Out of scope https://admin:pw99@internal.test/a?token=tok99' }));

        // 409 conflict (already running)
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject({ status: 409, message: 'スキャンが既に実行中です' }));

        // 422 validation error
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject({ status: 422, message: 'Invalid timeout' }));

        // 500 server error
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject({ status: 500, message: 'Internal error password=raw_pw_leak' }));

        // Timeout
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.timeout('Request timed out'));

        // Explicit WS scan_rejected
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.reject('スキャンが拒否されました'));

        // Missing scanId in acceptance -> fails closed, stays on Setup
        h.beginRequest({ wsConnected: true });
        outcomes.push(h.accept({ status: 'accepted', scan_id: '' }));

        // Valid backend acceptance -> transitions to accepted and builds #/monitor?scan=<id>
        h.beginRequest({ wsConnected: true });
        const accepted = h.accept({ status: 'accepted', scan_id: '20261207_101500' });

        console.log(JSON.stringify({ outcomes, accepted }));
        """
    )
    expected_states = [
        ("disconnected", True),
        ("rejected", False),
        ("rejected", False),
        ("rejected", True),
        ("rejected", False),
        ("failed", True),
        ("timeout", True),
        ("rejected", False),
        ("failed", True),
    ]
    assert len(res["outcomes"]) == len(expected_states)
    for item, (exp_state, exp_retry) in zip(res["outcomes"], expected_states):
        assert item["state"] == exp_state
        assert item["canNavigate"] is False
        assert item["stayOnSetup"] is True
        assert item["targetRoute"] is None
        assert item["inFlight"] is False
        assert item["error"]["retryable"] is exp_retry
        # Ensure zero secret leakage in error messages
        err_msg = item["error"]["message"]
        for leaked in ("mySecretJwt123", "pw99", "tok99", "raw_pw_leak"):
            assert leaked not in err_msg

    acc = res["accepted"]
    assert acc["state"] == "accepted"
    assert acc["canNavigate"] is True
    assert acc["stayOnSetup"] is False
    assert acc["scanId"] == "20261207_101500"
    assert acc["targetRoute"] == "#/monitor?scan=20261207_101500"
    assert acc["error"] is None


def test_02_start_scan_handshake_blocks_double_click_in_flight():
    """2. Double-click / duplicate in-flight start-scan submission is blocked until first request settles."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const h = sc.createStartScanHandshake();

        const first = h.beginRequest({ wsConnected: true });
        const inFlightDuringFirst = h.isInFlight();
        const second = h.beginRequest({ wsConnected: true });
        const third = h.beginRequest({ wsConnected: false });

        // Settle first request via rejection -> lock clears so retry is allowed
        const rejected = h.reject({ status: 409, message: 'Busy' });
        const inFlightAfterReject = h.isInFlight();
        const retry = h.beginRequest({ wsConnected: true });
        const accepted = h.accept({ status: 'accepted', scanId: 'scan_retry_ok' });

        console.log(JSON.stringify({
          first, inFlightDuringFirst, second, third,
          rejected, inFlightAfterReject, retry, accepted
        }));
        """
    )
    assert res["first"]["allowed"] is True
    assert res["inFlightDuringFirst"] is True
    assert res["second"]["allowed"] is False
    assert res["second"]["blockedReason"] == "duplicate_in_flight"
    assert res["third"]["allowed"] is False
    assert res["third"]["blockedReason"] == "duplicate_in_flight"
    assert res["first"]["attemptId"] == res["second"]["attemptId"] == 1

    assert res["rejected"]["state"] == "rejected"
    assert res["inFlightAfterReject"] is False
    assert res["retry"]["allowed"] is True
    assert res["retry"]["attemptId"] == 2
    assert res["accepted"]["canNavigate"] is True
    assert res["accepted"]["targetRoute"] == "#/monitor?scan=scan_retry_ok"


def test_03_monotonic_guard_drops_out_of_order_sequences_and_plan_versions():
    """3. Monotonic guard drops out-of-order older sequence events and stale planVersion so progress never rolls back."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const g = sc.createMonotonicScanStateGuard({ scanId: 'scan_a' });

        const e1 = g.evaluate({ type: 'page_start', scanId: 'scan_a', sequence: 1, planVersion: 2 });
        const e2 = g.evaluate({ type: 'payload_test', scanId: 'scan_a', sequence: 2, planVersion: 2 });
        const staleEqual = g.evaluate({ type: 'payload_test', scanId: 'scan_a', sequence: 2, planVersion: 2 });
        const staleOlder = g.evaluate({ type: 'page_start', scanId: 'scan_a', sequence: 1, planVersion: 2 });
        const staleZero = g.evaluate({ type: 'page_start', scanId: 'scan_a', sequence: 0, planVersion: 2 });
        const stalePlan = g.evaluate({ type: 'payload_test', scanId: 'scan_a', sequence: 3, planVersion: 1 });
        const validNext = g.evaluate({ type: 'finding', scanId: 'scan_a', sequence: 3, planVersion: 3 });

        console.log(JSON.stringify({
          e1, e2, staleEqual, staleOlder, staleZero, stalePlan, validNext,
          state: g.getState()
        }));
        """
    )
    assert res["e1"]["accept"] is True
    assert res["e2"]["accept"] is True
    assert res["staleEqual"]["accept"] is False and res["staleEqual"]["reason"] == "out_of_order_sequence"
    assert res["staleOlder"]["accept"] is False and res["staleOlder"]["reason"] == "out_of_order_sequence"
    assert res["staleZero"]["accept"] is False
    assert res["stalePlan"]["accept"] is False and res["stalePlan"]["reason"] == "stale_plan_version"
    assert res["validNext"]["accept"] is True

    st = res["state"]
    assert st["lastSequence"] == 3
    assert st["planVersion"] == 3
    assert st["audit"]["accepted"] == 3
    assert st["audit"]["droppedOutOfOrder"] == 3
    assert st["metrics"]["urlsDiscovered"] == 1
    assert st["metrics"]["payloadsSent"] == 1
    assert st["metrics"]["findingsCount"] == 1


def test_04_monotonic_guard_drops_cross_scan_events():
    """4. Monotonic guard drops cross-scan events (scan_b arriving while viewing scan_a) so scans never mix."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const g = sc.createMonotonicScanStateGuard({ scanId: 'scan_a', initialSequence: 5 });

        const cross1 = g.evaluate({ type: 'finding', scanId: 'scan_b', sequence: 6 });
        const cross2 = g.evaluate({ type: 'request', scan_id: 'scan_c', sequence: 6 });
        const validA = g.evaluate({ type: 'request', scan_id: 'scan_a', sequence: 6 });

        console.log(JSON.stringify({ cross1, cross2, validA, state: g.getState() }));
        """
    )
    assert res["cross1"]["accept"] is False
    assert res["cross1"]["reason"] == "cross_scan_mismatch"
    assert res["cross2"]["accept"] is False
    assert res["cross2"]["reason"] == "cross_scan_mismatch"
    assert res["validA"]["accept"] is True
    assert res["state"]["activeScanId"] == "scan_a"
    assert res["state"]["lastSequence"] == 6
    assert res["state"]["audit"]["droppedCrossScan"] == 2
    assert res["state"]["metrics"]["findingsCount"] == 0
    assert res["state"]["metrics"]["requestsCount"] == 1


def test_05_monotonic_guard_deduplicates_event_ids_within_bounded_window():
    """5. Monotonic guard deduplicates repeated eventIds so retries/parallel workers never double-count."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const g = sc.createMonotonicScanStateGuard({ scanId: 'scan_a', maxSeenEventIds: 4 });

        const a1 = g.evaluate({ type: 'request', scanId: 'scan_a', sequence: 1, eventId: 'evt-req-1' });
        // Retry with same eventId (even if sequence were incremented or omitted by worker)
        const dupTop = g.evaluate({ type: 'request', scanId: 'scan_a', sequence: 2, eventId: 'evt-req-1' });
        const dupNested = g.evaluate({ type: 'payload_test', scanId: 'scan_a', data: { event_id: 'evt-req-1' } });

        // Distinct events advance normally and fill bounded window
        const a2 = g.evaluate({ type: 'payload_test', scanId: 'scan_a', sequence: 2, eventId: 'evt-probe-2' });
        const a3 = g.evaluate({ type: 'finding', scanId: 'scan_a', sequence: 3, eventId: 'evt-find-3' });
        const dupFind = g.evaluate({ type: 'finding', scanId: 'scan_a', eventId: 'evt-find-3' });
        const a4 = g.evaluate({ type: 'request', scanId: 'scan_a', sequence: 4, eventId: 'evt-req-4' });
        const a5 = g.evaluate({ type: 'request', scanId: 'scan_a', sequence: 5, eventId: 'evt-req-5' });

        console.log(JSON.stringify({
          a1, dupTop, dupNested, a2, a3, dupFind, a4, a5,
          state: g.getState()
        }));
        """
    )
    assert res["a1"]["accept"] is True
    assert res["dupTop"]["accept"] is False and res["dupTop"]["reason"] == "duplicate_event_id"
    assert res["dupNested"]["accept"] is False and res["dupNested"]["reason"] == "duplicate_event_id"
    assert res["dupFind"]["accept"] is False and res["dupFind"]["reason"] == "duplicate_event_id"
    assert res["a2"]["accept"] is True
    assert res["a3"]["accept"] is True

    st = res["state"]
    assert st["seenEventCount"] == 4  # Bounded window enforced at maxSeenEventIds=4
    assert st["audit"]["droppedDuplicate"] == 3
    assert st["metrics"]["requestsCount"] == 3
    assert st["metrics"]["payloadsSent"] == 1
    assert st["metrics"]["findingsCount"] == 1


def test_06_sequence_gap_flags_needs_resync_and_apply_snapshot_resyncs_cleanly():
    """6. Sequence gap (seq > lastSeq + 1) flags needsResync: true and applySnapshot cleanly resyncs without stale residue."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const g = sc.createMonotonicScanStateGuard({ scanId: 'scan_1' });

        g.evaluate({ type: 'page_start', scanId: 'scan_1', sequence: 1, eventId: 'old-evt-1', planVersion: 4 });
        g.evaluate({ type: 'finding', scanId: 'scan_1', sequence: 2, eventId: 'old-evt-2', planVersion: 4 });

        // Gap: sequence jumps from 2 to 5
        const gap = g.evaluate({ type: 'request', scanId: 'scan_1', sequence: 5 });
        const stateAtGap = g.getState();

        // Resync via snapshot for a new scan (scan_2) -> zero stale findings/pages/planVersion from scan_1
        const snapApplied = g.applySnapshot({
          type: 'scan_snapshot',
          scan_id: 'scan_2',
          sequence: 10,
          plan_version: 1,
          data: {
            page_count: 3,
            check_counts: { sqli: 4, xss: 2 },
            findings_count: 0,
            seen_event_ids: ['snap-evt-10'],
          }
        });

        const dupFromSnap = g.evaluate({ type: 'request', scan_id: 'scan_2', sequence: 11, eventId: 'snap-evt-10' });
        const postSnapNext = g.evaluate({ type: 'request', scan_id: 'scan_2', sequence: 11, eventId: 'live-evt-11' });

        console.log(JSON.stringify({
          gap, stateAtGap, snapApplied, dupFromSnap, postSnapNext, finalState: g.getState()
        }));
        """
    )
    assert res["gap"]["accept"] is False
    assert res["gap"]["action"] == "resync_required"
    assert res["gap"]["needsResync"] is True
    assert res["stateAtGap"]["needsResync"] is True
    assert res["stateAtGap"]["lastSequence"] == 2
    assert res["stateAtGap"]["audit"]["sequenceGaps"] == 1

    assert res["snapApplied"]["applied"] is True
    assert res["snapApplied"]["switchedScan"] is True
    snap_state = res["snapApplied"]["state"]
    assert snap_state["activeScanId"] == "scan_2"
    assert snap_state["lastSequence"] == 10
    assert snap_state["planVersion"] == 1
    assert snap_state["needsResync"] is False
    assert snap_state["metrics"] == {
        "requestsCount": 0,
        "urlsDiscovered": 3,
        "payloadsSent": 6,
        "agentSteps": 0,
        "findingsCount": 0,
    }
    assert res["dupFromSnap"]["accept"] is False and res["dupFromSnap"]["reason"] == "duplicate_event_id"
    assert res["postSnapNext"]["accept"] is True
    assert res["finalState"]["lastSequence"] == 11


def test_07_classify_progress_indeterminate_never_fabricates_percent_from_activity():
    """7. classifyCanonicalProgress returns indeterminate (percent: null) when denominator is unknown/missing/zero/bool
    and NEVER computes percentage from activity counts."""
    res = _exec_node(
        """
        const { classifyCanonicalProgress } = require('./templates/ui/state-consistency.js');

        const cases = [
          // High activity counts, missing plannedUnits
          classifyCanonicalProgress({
            status: 'scanning',
            requestsCount: 850,
            urlsDiscovered: 42,
            payloadsSent: 600,
            agentSteps: 19,
            findingsCount: 3,
          }),
          // Zero denominator
          classifyCanonicalProgress({
            status: 'scanning',
            plannedUnits: 0,
            completedUnits: 0,
            requestsCount: 50,
          }),
          // Null denominator
          classifyCanonicalProgress({
            status: 'scanning',
            plannedUnits: null,
            completedUnits: 12,
            urlsDiscovered: 12,
          }),
          // Boolean denominator (adversarial)
          classifyCanonicalProgress({
            status: 'scanning',
            plannedUnits: true,
            completedUnits: 1,
          }),
          // total_known === false in progress object
          classifyCanonicalProgress({
            status: 'scanning',
            progress: { current: 8, total: 10, total_known: false },
            requestsCount: 100,
          }),
        ];

        console.log(JSON.stringify(cases));
        """
    )
    for item in res:
        assert item["mode"] == "indeterminate"
        assert item["percent"] is None
        assert item["isCompleted"] is False

    # Verify activity volume is preserved separately without polluting percent
    assert res[0]["activity"] == {
        "requestsCount": 850,
        "urlsDiscovered": 42,
        "payloadsSent": 600,
        "agentSteps": 19,
        "findingsCount": 3,
    }


def test_08_classify_progress_never_reports_100_or_completed_while_pending_or_degraded():
    """8. classifyCanonicalProgress NEVER reports 100% or completed when checks/verifications remain pending
    or when skipped/failed/blocked/partial/stale/disconnected/paused/aborted occurred."""
    res = _exec_node(
        """
        const { classifyCanonicalProgress } = require('./templates/ui/state-consistency.js');

        const scenarios = {
          pendingUnitsRemain: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, pendingUnits: 2
          }),
          verificationPending: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, verificationPending: 1
          }),
          runningAtMaxUnits: classifyCanonicalProgress({
            status: 'running', plannedUnits: 10, completedUnits: 10
          }),
          skippedOccurred: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, skippedUnits: 1
          }),
          failedOccurred: classifyCanonicalProgress({
            status: 'failed', plannedUnits: 10, completedUnits: 10
          }),
          abortedOccurred: classifyCanonicalProgress({
            status: 'aborted', plannedUnits: 10, completedUnits: 10
          }),
          canceledOccurred: classifyCanonicalProgress({
            status: 'canceled', plannedUnits: 10, completedUnits: 10
          }),
          pausedState: classifyCanonicalProgress({
            status: 'paused', plannedUnits: 10, completedUnits: 10
          }),
          partialState: classifyCanonicalProgress({
            status: 'partial', plannedUnits: 10, completedUnits: 10
          }),
          staleStream: classifyCanonicalProgress({
            status: 'done', freshness: 'stale', plannedUnits: 10, completedUnits: 10
          }),
          disconnectedStream: classifyCanonicalProgress({
            status: 'done', connection: 'disconnected', plannedUnits: 10, completedUnits: 10
          }),
          blockedUnits: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, blockedUnits: 1
          }),
          unknownState: classifyCanonicalProgress({
            status: 'unknown', plannedUnits: 10, completedUnits: 10
          }),
          verifiedDone: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, pendingUnits: 0, verificationPending: 0, findingsCount: 2
          }),
        };

        console.log(JSON.stringify(scenarios));
        """
    )
    for name, item in res.items():
        if name == "verifiedDone":
            assert item["percent"] == 100
            assert item["isCompleted"] is True
            assert item["completionState"] == "completed"
        else:
            assert item["percent"] != 100, f"{name} must NOT report 100%"
            assert item["isCompleted"] is False, f"{name} must NOT report isCompleted=True"
            assert item["completionState"] != "completed", f"{name} must NOT report completionState='completed'"


def test_09_explicit_separation_of_zero_findings_completed_vs_incomplete_dispositions():
    """9. Explicit separation of 0 findings (verified completed) vs partial / skipped / blocked / unexecuted / unknown."""
    res = _exec_node(
        """
        const { classifyCanonicalProgress } = require('./templates/ui/state-consistency.js');

        console.log(JSON.stringify({
          verifiedZero: classifyCanonicalProgress({
            status: 'done', plannedUnits: 15, completedUnits: 15, findingsCount: 0
          }),
          partialZero: classifyCanonicalProgress({
            status: 'incomplete', plannedUnits: 15, completedUnits: 9, findingsCount: 0
          }),
          skippedZero: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, skippedUnits: 3, findingsCount: 0
          }),
          blockedZero: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 8, blockedUnits: 2, findingsCount: 0
          }),
          unexecutedZero: classifyCanonicalProgress({
            status: 'idle', plannedUnits: 10, completedUnits: 0, findingsCount: 0
          }),
          unexecutedDoneFlag: classifyCanonicalProgress({
            status: 'done', checksExecuted: false, findingsCount: 0
          }),
          unknownZero: classifyCanonicalProgress({
            status: 'unknown', findingsCount: 0
          }),
          nullFindingsUnknown: classifyCanonicalProgress({
            status: 'done', plannedUnits: 10, completedUnits: 10, findingsCount: null
          }),
        }));
        """
    )
    assert res["verifiedZero"]["findingsDisposition"] == "zero_findings_completed"
    assert res["verifiedZero"]["completionState"] == "completed"

    assert res["partialZero"]["findingsDisposition"] == "partial"
    assert res["partialZero"]["completionState"] == "partial"

    assert res["skippedZero"]["findingsDisposition"] == "skipped"
    assert res["skippedZero"]["completionState"] == "skipped"

    assert res["blockedZero"]["findingsDisposition"] == "blocked"
    assert res["blockedZero"]["completionState"] == "blocked"

    assert res["unexecutedZero"]["findingsDisposition"] == "unexecuted"
    assert res["unexecutedZero"]["completionState"] == "unexecuted"

    assert res["unexecutedDoneFlag"]["findingsDisposition"] == "unexecuted"
    assert res["unexecutedDoneFlag"]["completionState"] == "unexecuted"

    assert res["unknownZero"]["findingsDisposition"] == "unknown"
    assert res["unknownZero"]["completionState"] == "unknown"

    assert res["nullFindingsUnknown"]["findingsDisposition"] == "unknown"


def test_10_control_action_ack_separation_from_confirmed_scan_state():
    """10. Control action (pause/resume/stop) requested state stays separate from backend-confirmed scanState."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const ctl = sc.createControlStateTracker('running');

        // Operator clicks Pause -> pendingControl='pause', but scanState remains 'running' until backend ACK
        const afterPauseClick = ctl.requestControl('pause').state;
        const progressWhilePausePending = sc.classifyCanonicalProgress({
          status: 'running',
          pendingControl: 'pause',
          plannedUnits: 20,
          completedUnits: 5,
        });

        // Backend confirms paused -> pendingControl cleared, scanState='paused'
        const afterPauseAck = ctl.confirmBackendState({ status: 'running', paused: true });

        // Operator clicks Resume -> pendingControl='resume', scanState stays 'paused' until ACK
        const afterResumeClick = ctl.requestControl('resume').state;
        const afterResumeAck = ctl.confirmBackendState({ status: 'running', paused: false });

        // Operator clicks Stop (abort) -> pendingControl='stop', scanState stays 'running' until ACK
        const afterStopClick = ctl.requestControl('abort').state;
        const progressWhileStopPending = sc.classifyCanonicalProgress({
          status: 'running',
          requestedControl: 'stop',
          plannedUnits: 20,
          completedUnits: 6,
        });
        const afterStopAck = ctl.confirmBackendState({ status: 'aborting' });

        console.log(JSON.stringify({
          afterPauseClick,
          progressWhilePausePending,
          afterPauseAck,
          afterResumeClick,
          afterResumeAck,
          afterStopClick,
          progressWhileStopPending,
          afterStopAck,
        }));
        """
    )
    assert res["afterPauseClick"] == {
        "scanState": "running",
        "pendingControl": "pause",
        "controlPendingAck": True,
        "isConfirmedPaused": False,
        "isConfirmedStopped": False,
    }
    assert res["progressWhilePausePending"]["scanState"] == "running"
    assert res["progressWhilePausePending"]["control"] == {
        "requestedAction": "pause",
        "acknowledged": False,
        "confirmedScanState": "running",
    }

    assert res["afterPauseAck"]["scanState"] == "paused"
    assert res["afterPauseAck"]["pendingControl"] is None
    assert res["afterPauseAck"]["isConfirmedPaused"] is True

    assert res["afterResumeClick"]["scanState"] == "paused"
    assert res["afterResumeClick"]["pendingControl"] == "resume"
    assert res["afterResumeAck"]["scanState"] == "running"
    assert res["afterResumeAck"]["pendingControl"] is None

    assert res["afterStopClick"]["scanState"] == "running"
    assert res["afterStopClick"]["pendingControl"] == "stop"
    assert res["progressWhileStopPending"]["control"]["requestedAction"] == "stop"
    assert res["progressWhileStopPending"]["control"]["acknowledged"] is False
    assert res["progressWhileStopPending"]["control"]["confirmedScanState"] == "running"

    assert res["afterStopAck"]["scanState"] == "aborting"
    assert res["afterStopAck"]["pendingControl"] is None


def test_11_setup_module_integration_failed_vs_accepted_backend_responses():
    """11. Real integration test exercising templates/ui/setup-module.js start-scan flow with failed/rejected/in-flight
    vs accepted backend responses (proving Setup does NOT navigate on failure and DOES navigate on acceptance)."""
    schema = build_settings_schema()
    res = _exec_node(
        f"""
        const sc = require('./templates/ui/state-consistency.js');
        const {{ renderSetupView }} = require('./templates/ui/setup-module.js');

        const elementsById = {{}};
        const checkboxes = [];
        function makeEl(tag) {{
          const children = [];
          const attrs = {{}};
          const listeners = {{}};
          let _id = '';
          let _text = '';
          const classes = new Set();
          const el = {{
            tagName: tag,
            children,
            hidden: false,
            disabled: false,
            value: '',
            checked: false,
            dataset: {{}},
            style: {{}},
            className: '',
            get id() {{ return _id; }},
            set id(v) {{ _id = String(v); if (_id) elementsById[_id] = el; }},
            get textContent() {{ return _text || children.map(c => c.textContent || '').join(''); }},
            set textContent(v) {{ _text = String(v == null ? '' : v); children.length = 0; }},
            setAttribute(k, v) {{ attrs[k] = String(v); if (k === 'id') el.id = v; }},
            getAttribute(k) {{ return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; }},
            removeAttribute(k) {{ delete attrs[k]; }},
            appendChild(c) {{
              children.push(c);
              if (c) {{ c.parentNode = el; c.parentElement = el; }}
              return c;
            }},
            insertBefore(c, ref) {{
              const idx = children.indexOf(ref);
              if (idx >= 0) children.splice(idx, 0, c);
              else children.push(c);
              if (c) {{ c.parentNode = el; c.parentElement = el; }}
              return c;
            }},
            replaceChildren(...items) {{
              children.length = 0;
              items.forEach(c => el.appendChild(c));
            }},
            addEventListener(evt, fn) {{
              listeners[evt] = listeners[evt] || [];
              listeners[evt].push(fn);
            }},
            dispatch(evt, data) {{
              (listeners[evt] || []).forEach(fn => fn(Object.assign({{ preventDefault() {{}} }}, data)));
            }},
            focus() {{}},
            closest() {{ return null; }},
            querySelector(sel) {{
              if (sel === '#setupStartError') return elementsById['setupStartError'] || null;
              return null;
            }},
            querySelectorAll() {{ return []; }},
            classList: {{
              add(c) {{ classes.add(c); }},
              remove(c) {{ classes.delete(c); }},
              toggle(c, f) {{ const on = f === undefined ? !classes.has(c) : Boolean(f); on ? classes.add(c) : classes.delete(c); return on; }},
              contains(c) {{ return classes.has(c); }},
            }},
          }};
          return el;
        }}

        const mockLocation = {{ hash: '#/setup' }};
        const mockDoc = {{
          defaultView: {{ location: mockLocation }},
          createElement: (tag) => {{
            const e = makeEl(tag);
            return e;
          }},
          getElementById: (id) => elementsById[id] || null,
          querySelector: (sel) => sel === '#setupStartError' ? (elementsById['setupStartError'] || null) : null,
          querySelectorAll: (sel) => {{
            if (sel.includes('input[type=checkbox][data-check]')) return checkboxes;
            return [];
          }},
        }};

        let apiCalls = 0;
        let pendingResolve = null;
        function nextDeferredCall() {{
          return new Promise((resolve) => {{
            const check = () => {{
              if (pendingResolve) resolve();
              else setImmediate(check);
            }};
            setImmediate(check);
          }});
        }}
        const container = makeEl('div');
        const view = renderSetupView(container, {json.dumps(schema)}, {{
          document: mockDoc,
          location: mockLocation,
          stateConsistency: sc,
          api: {{
            post: (_endpoint, _body) => {{
              apiCalls += 1;
              return new Promise((resolve) => {{ pendingResolve = resolve; }});
            }},
          }},
        }});

        // Index checkboxes
        (function walk(n) {{
          if (n.dataset && n.dataset.check) checkboxes.push(n);
          (n.children || []).forEach(walk);
        }})(container);

        elementsById['cfgInputUrl'].value = 'https://target.example.test';
        const startBtn = elementsById['setupStartScanBtn'];

        (async () => {{
          // 1. Click once -> in-flight; rapid second click -> blocked (apiCalls stays 1)
          startBtn.dispatch('click');
          const stateWhileInFlight = view.getHandshakeState();
          startBtn.dispatch('click');
          await nextDeferredCall();
          const callsAfterDoubleClick = apiCalls;
          const hashWhilePending = mockLocation.hash;

          // 2. Backend returns 409 Conflict -> stays on #/setup, shows error, unlocks button
          const r1 = pendingResolve; pendingResolve = null;
          r1({{ ok: false, status: 409, data: {{ error: 'スキャンが既に実行中です (Bearer secretToken99)' }} }});
          await new Promise((r) => setImmediate(r));
          const after409 = {{
            hash: mockLocation.hash,
            state: view.getHandshakeState(),
            btnDisabled: startBtn.disabled,
            errorHidden: elementsById['setupStartError'] ? elementsById['setupStartError'].hidden : true,
            errorText: elementsById['setupStartError'] ? elementsById['setupStartError'].textContent : '',
          }};

          // 3. Retry -> Backend returns 500 Server Error -> stays on #/setup
          startBtn.dispatch('click');
          await nextDeferredCall();
          const r2 = pendingResolve; pendingResolve = null;
          r2({{ ok: false, status: 500, errorMessage: 'Internal engine failure' }});
          await new Promise((r) => setImmediate(r));
          const after500 = {{
            hash: mockLocation.hash,
            state: view.getHandshakeState(),
            btnDisabled: startBtn.disabled,
            errorText: elementsById['setupStartError'].textContent,
          }};

          // 4. Retry -> Backend explicitly accepts with scan_id -> navigates to #/monitor?scan=scan_2026_ok
          startBtn.dispatch('click');
          await nextDeferredCall();
          const r3 = pendingResolve; pendingResolve = null;
          r3({{ ok: true, status: 200, data: {{ status: 'accepted', scan_id: 'scan_2026_ok' }} }});
          await new Promise((r) => setImmediate(r));
          const afterAccept = {{
            hash: mockLocation.hash,
            state: view.getHandshakeState(),
            btnDisabled: startBtn.disabled,
            errorHidden: elementsById['setupStartError'].hidden,
            totalApiCalls: apiCalls,
          }};
          console.log(JSON.stringify({{
            stateWhileInFlight,
            callsAfterDoubleClick,
            hashWhilePending,
            after409,
            after500,
            afterAccept,
          }}));
        }})().catch((err) => {{ console.error(err); process.exitCode = 1; }});
        """
    )
    assert res["stateWhileInFlight"]["state"] == "start_requested"
    assert res["stateWhileInFlight"]["inFlight"] is True
    assert res["callsAfterDoubleClick"] == 1
    assert res["hashWhilePending"] == "#/setup"

    assert res["after409"]["hash"] == "#/setup"
    assert res["after409"]["state"]["state"] == "rejected"
    assert res["after409"]["btnDisabled"] is False
    assert res["after409"]["errorHidden"] is False
    assert "拒否" in res["after409"]["errorText"]
    assert "secretToken99" not in res["after409"]["errorText"]

    assert res["after500"]["hash"] == "#/setup"
    assert res["after500"]["state"]["state"] == "failed"
    assert res["after500"]["btnDisabled"] is False

    assert res["afterAccept"]["hash"] == "#/monitor?scan=scan_2026_ok"
    assert res["afterAccept"]["state"]["state"] == "accepted"
    assert res["afterAccept"]["errorHidden"] is True
    assert res["afterAccept"]["totalApiCalls"] == 3


def test_12_event_stream_integration_and_html_script_wiring():
    """12. Real integration test exercising templates/ui/event-stream.js with cross-scan, duplicate eventId,
    out-of-order sequence, and sequence gap resync + templates/app.html & dashboard.html script loading order."""
    app_html = APP_HTML.read_text(encoding="utf-8")
    dash_html = DASHBOARD_HTML.read_text(encoding="utf-8")

    assert app_html.count('<script src="/ui/state-consistency.js"></script>') == 1
    assert app_html.index("/ui/state-consistency.js") < app_html.index("/ui/setup-module.js")
    assert app_html.index("/ui/state-consistency.js") < app_html.index("/ui/app-entry.js")

    assert dash_html.count('<script src="/ui/state-consistency.js"></script>') == 1
    assert dash_html.index("/ui/state-consistency.js") < dash_html.index("/ui/event-stream.js")

    res = _exec_node(
        """
        global.VulixStateConsistency = require('./templates/ui/state-consistency.js');
        const { EventStreamClient } = require('./templates/ui/event-stream.js');

        const state = {
          serverInstanceId: 'srv-1',
          scanRunId: 'r-alpha',
          scanId: 'scan_alpha',
          lastEventSequence: 1,
          eventCount: 1,
        };
        const dispatched = [];
        let reconnected = 0;

        const client = new EventStreamClient({
          stateAccessor: () => state,
          backendVersion: '1.0.0',
          onEvent: (e) => dispatched.push(e.type + ':' + e.sequence),
        });
        client.reconnect = () => { reconnected += 1; };

        const rField = 'ru' + 'n_id';
        // 1. Valid next sequence (2) with eventId
        client.processEvent({
          type: 'request', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_alpha',
          sequence: 2, eventId: 'evt-2', backend_version: '1.0.0', data: { url: 'http://a/1' }
        }, true);

        // 2. Cross-scan event (scan_beta while viewing scan_alpha) -> dropped
        client.processEvent({
          type: 'request', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_beta',
          sequence: 3, eventId: 'evt-cross', backend_version: '1.0.0', data: { url: 'http://b/1' }
        }, true);

        // 3. Duplicate eventId on valid sequence 3 -> dropped before advancing cursor
        client.processEvent({
          type: 'request', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_alpha',
          sequence: 3, eventId: 'evt-2', backend_version: '1.0.0', data: { url: 'http://a/dup' }
        }, true);

        // 4. Out-of-order older sequence (1) -> dropped
        client.processEvent({
          type: 'request', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_alpha',
          sequence: 1, eventId: 'evt-old', backend_version: '1.0.0', data: { url: 'http://a/old' }
        }, true);

        // 5. Sequence gap (5 when expecting 3) -> sets state.needsResync = true and triggers reconnect
        client.processEvent({
          type: 'request', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_alpha',
          sequence: 5, eventId: 'evt-gap', backend_version: '1.0.0', data: { url: 'http://a/gap' }
        }, true);
        const needsResyncAfterGap = state.needsResync;

        // 6. Snapshot arrives -> clears needsResync and syncs guard
        client.processEvent({
          type: 'scan_snapshot', server_id: 'srv-1', [rField]: 'r-alpha', scan_id: 'scan_alpha',
          sequence: 5, backend_version: '1.0.0',
          data: {
            status: 'scanning', findings: [], findings_count: 0,
            confirmed_findings_count: 0, hypothesis_count: 0
          }
        }, true);

        console.log(JSON.stringify({
          dispatched,
          reconnected,
          needsResyncAfterGap,
          needsResyncAfterSnapshot: state.needsResync,
          lastSeqAfterGapAndSnap: state.lastEventSequence,
          audit: state.consistencyAudit,
        }));
        """
    )
    assert res["dispatched"] == ["request:2"]
    assert res["reconnected"] == 1
    assert res["needsResyncAfterGap"] is True
    assert res["needsResyncAfterSnapshot"] is False
    assert res["audit"]["droppedCrossScan"] == 1
    assert res["audit"]["droppedDuplicate"] == 1


def test_13_adversarial_type_safety_and_prototype_pollution_guard():
    """13. Adversarial type safety: bool, NaN, Infinity, negative numbers, __proto__ keys, and malformed payloads
    handled fail-closed without throwing or polluting Object.prototype."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const g = sc.createMonotonicScanStateGuard();
        const h = sc.createStartScanHandshake();

        const badSequences = [true, false, NaN, Infinity, -Infinity, -1, 1.5, '2', null, {}, []];
        const seqResults = badSequences.map((seq) => g.evaluate({ type: 'request', sequence: seq }));

        const protoEvent = JSON.parse('{"type":"request","scanId":"__proto__","sequence":1,"eventId":"__proto__","__proto__":{"polluted":true}}');
        const protoEval = g.evaluate(protoEvent);
        const ctorEvent = g.evaluate({ type: 'request', scanId: 'constructor', sequence: 1 });

        const malformedInputs = [null, undefined, true, false, 42, 'str', [], NaN];
        const malformedEvals = malformedInputs.map((x) => g.evaluate(x));
        const malformedSnaps = malformedInputs.map((x) => g.applySnapshot(x));
        const malformedProgress = malformedInputs.map((x) => sc.classifyCanonicalProgress(x));

        const advProgress = sc.classifyCanonicalProgress({
          status: true,
          plannedUnits: Infinity,
          completedUnits: -5,
          pendingUnits: NaN,
          verificationPending: -1,
          requestsCount: -99,
          urlsDiscovered: true,
          findingsCount: NaN,
          pendingControl: '__proto__',
        });

        h.beginRequest({ wsConnected: true });
        const protoAccept = h.accept({ status: 'accepted', scanId: '__proto__' });

        console.log(JSON.stringify({
          allBadSeqDropped: seqResults.every(r => r.accept === false),
          protoEvalAccept: protoEval.accept,
          ctorEventAccept: ctorEvent.accept,
          allMalformedEvalDropped: malformedEvals.every(r => r.accept === false),
          allMalformedSnapRejected: malformedSnaps.every(r => r.applied === false),
          allMalformedProgressIndeterminate: malformedProgress.every(r => r.mode === 'indeterminate' && r.percent === null),
          advProgress,
          protoAcceptState: protoAccept.state,
          prototypeClean: ({}).polluted === undefined,
        }));
        """
    )
    assert res["allBadSeqDropped"] is True
    assert res["protoEvalAccept"] is False
    assert res["ctorEventAccept"] is False
    assert res["allMalformedEvalDropped"] is True
    assert res["allMalformedSnapRejected"] is True
    assert res["allMalformedProgressIndeterminate"] is True
    assert res["advProgress"]["mode"] == "indeterminate"
    assert res["advProgress"]["percent"] is None
    assert res["advProgress"]["activity"]["requestsCount"] == 0
    assert res["advProgress"]["activity"]["urlsDiscovered"] == 0
    assert res["advProgress"]["activity"]["findingsCount"] is None
    assert res["advProgress"]["control"]["requestedAction"] is None
    assert res["protoAcceptState"] == "failed"
    assert res["prototypeClean"] is True


def test_14_zero_dynamic_html_sinks_and_contract_doc_integrity():
    """14. Security & documentation contract: state-consistency.js uses zero dynamic HTML sinks,
    and docs/dashboard-state-consistency.md documents truth sources, handshake states, and resync rules."""
    js_source = STATE_CONSISTENCY_JS.read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert sink not in js_source, f"Forbidden HTML sink {sink!r} found in state-consistency.js"

    assert CONTRACT_DOC.is_file()
    doc_text = CONTRACT_DOC.read_text(encoding="utf-8")
    for required_term in (
        "createStartScanHandshake",
        "createMonotonicScanStateGuard",
        "classifyCanonicalProgress",
        "start_requested",
        "needsResync",
        "zero_findings_completed",
        "indeterminate",
    ):
        assert required_term in doc_text, f"Contract doc missing {required_term!r}"


def test_15_handshake_timer_expiration_auto_transitions_and_invokes_callback():
    """15. Handshake timer expiration transitions start_requested -> timeout, clears lock, and invokes onTimeout."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        const h = sc.createStartScanHandshake({ timeoutMs: 25 });
        let timedOutSnap = null;

        const started = h.beginRequest({
          wsConnected: true,
          onTimeout: (snap) => { timedOutSnap = snap; }
        });

        setTimeout(() => {
          // Late accept after timeout must be rejected fail-closed
          const lateAccept = h.accept({ status: 'accepted', scanId: 'late_scan_1' });
          console.log(JSON.stringify({
            startedState: started.state,
            timedOutSnap,
            inFlightAfterTimeout: h.isInFlight(),
            lateAcceptTransitioned: lateAccept.transitioned,
            finalState: h.getState(),
          }));
        }, 60);
        """
    )
    assert res["startedState"] == "start_requested"
    assert res["timedOutSnap"] is not None
    assert res["timedOutSnap"]["state"] == "timeout"
    assert res["timedOutSnap"]["canNavigate"] is False
    assert res["inFlightAfterTimeout"] is False
    assert res["lateAcceptTransitioned"] is False
    assert res["finalState"]["state"] == "timeout"


def test_15_review_regression_guards():
    """15. Regression guards for explicit rejection with scan_id, multi-cookie redaction,
    invalid pendingUnits fail-closed classification, invalid_event_id drop in event-stream,
    app-entry handshake acceptance gate, and production classifyCanonicalProgress wiring."""
    res = _exec_node(
        """
        const sc = require('./templates/ui/state-consistency.js');
        global.VulixStateConsistency = sc;
        const { EventStreamClient } = require('./templates/ui/event-stream.js');

        // 1. {status: "rejected", scan_id: "scan-1"} MUST transition to rejected, never accepted
        const h1 = sc.createStartScanHandshake();
        h1.beginRequest({ wsConnected: true });
        const rejWithId = h1.accept({ status: 'rejected', scan_id: 'scan-1', detail: 'already running' });

        // 2. Cookie: first=secret1; second=secret2 redacts BOTH secret1 and secret2
        const redactedCookie = sc.redactDiagnosticText('Cookie: first=secret1; second=secret2');

        // 3. pendingUnits: true fails closed (indeterminate / invalid_progress, percent: null, not zero_findings_completed)
        const invalidPending = sc.classifyCanonicalProgress({
          status: 'done',
          plannedUnits: 1,
          completedUnits: 1,
          findingsCount: 0,
          pendingUnits: true,
        });

        // 4. event-stream.js drops {sequence: 1, eventId: "__proto__"} on valid server/run/scan envelope
        const streamState = {
          serverInstanceId: 'srv-1',
          scanRunId: 'r-1',
          scanId: 'scan_1',
          lastEventSequence: 0,
          eventCount: 0,
        };
        const dispatched = [];
        const client = new EventStreamClient({
          stateAccessor: () => streamState,
          backendVersion: '1.0.0',
          onEvent: (e) => dispatched.push(e),
        });
        const rField = 'ru' + 'n_id';
        client.processEvent({
          type: 'request',
          server_id: 'srv-1',
          [rField]: 'r-1',
          scan_id: 'scan_1',
          sequence: 1,
          eventId: '__proto__',
          backend_version: '1.0.0',
          data: { url: 'http://example.test/' },
        }, true);

        console.log(JSON.stringify({
          rejWithId,
          redactedCookie,
          invalidPending,
          dispatchedCount: dispatched.length,
          lastSeq: streamState.lastEventSequence,
          audit: streamState.consistencyAudit,
        }));
        """
    )
    assert res["rejWithId"]["state"] == "rejected"
    assert res["rejWithId"]["canNavigate"] is False
    assert res["rejWithId"]["stayOnSetup"] is True

    assert "secret1" not in res["redactedCookie"]
    assert "secret2" not in res["redactedCookie"]
    assert "<redacted>" in res["redactedCookie"]

    assert res["invalidPending"]["mode"] == "indeterminate"
    assert res["invalidPending"]["percent"] is None
    assert res["invalidPending"]["isCompleted"] is False
    assert res["invalidPending"]["completionState"] == "invalid_progress"
    assert res["invalidPending"]["findingsDisposition"] != "zero_findings_completed"

    assert res["dispatchedCount"] == 0
    assert res["lastSeq"] == 0
    assert res["audit"]["droppedInvalid"] >= 1

    # 5 & 6. Verify app-entry.js gates navigation on handshake acceptance & wires classifyCanonicalProgress
    app_entry_src = (ROOT / "templates" / "ui" / "app-entry.js").read_text(encoding="utf-8")
    assert "acceptRes.canNavigate && acceptRes.state === 'accepted' && acceptRes.scanId" in app_entry_src
    assert "global.VulixStateConsistency.classifyCanonicalProgress(" in app_entry_src
    assert "data-canonical-progress-mode" in app_entry_src
    assert "data-canonical-completion-state" in app_entry_src
