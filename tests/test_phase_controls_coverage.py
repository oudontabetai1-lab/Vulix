"""durable decision / gap / frontier の coverage 接続テスト（純粋関数・tmp_path のみ）。"""
from __future__ import annotations

from pathlib import Path

from wscan import check_coverage, checkpoint as cp, phase_contract as pc
from wscan.engine import ScanEngine
from wscan.intervention import ScanController
from wscan.phase_runtime import PhaseRunOwner, SEND_FACTS, reconcile_coverage_inputs
from wscan.probe_ledger import (
    ProbeAttemptRecord,
    ProbeOutcome,
    ProbeRole,
    RequestRecord,
    ResponseRecord,
    Transport,
)
from wscan.probe_recorder import ProbeLedger

URL = "http://127.0.0.1:9000/app"


def _spec(depth: pc.Depth = pc.Depth.FULL) -> pc.ExecutionSpec:
    return pc.ExecutionSpec(
        schema_version=1,
        depth=depth,
        start_phase=pc.Phase.PREPARE,
        end_phase=pc.Phase.FINALIZE,
        boundaries=tuple(
            pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO)
            for p in pc.SUPPORTED_BOUNDARY_PHASES
        ),
    )


def _allow(*_):
    return dict.fromkeys(SEND_FACTS, True)


def _owner(
    tmp_path: Path,
    *,
    depth: pc.Depth = pc.Depth.FULL,
    recording_only: bool = False,
    name: str = "scan",
) -> PhaseRunOwner:
    limits = (
        {"target_requests": 20, "active_seconds": 120.0, "work_steps": 20, "concurrency": 2}
        if depth in (pc.Depth.QUICK, pc.Depth.ADAPTIVE)
        else None
    )
    caps = (
        pc.SpecCapabilities(
            depth_bounds=pc.DepthBounds(
                target_requests=20, active_seconds=120.0, work_steps=20, concurrency=2
            )
        )
        if limits
        else None
    )
    intent = pc.StartIntent(
        command_id=f"start-{name}",
        kind=pc.StartIntentKind.START,
        execution=_spec(depth),
        source=None,
        rerun_phase=None,
        config={},
    )
    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path,
        scan_dir=tmp_path / name,
        target_url=URL,
        checks=["security_headers", "xss"],
        intent=intent,
        budget_limits=limits,
        capabilities=caps,
        recording_only=recording_only,
    )
    assert owner is not None, receipt
    if not recording_only:
        owner.fact_provider = _allow
        owner.attach_controller(ScanController())
        owner.advance_phase(pc.Phase.DISCOVER)
    return owner


def test_quick_is_partial_with_planned_depth_stop_even_when_quick_plan_done(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, name="quick")
    reconciled = check_coverage.reconcile_evidence(
        planned={"u1": {"check": "security_headers", "role": "discover", "rules": ["csp"], "executed": True}},
        recorded={
            "u1": [
                {
                    "check": "security_headers",
                    "role": "discover",
                    "decision_version": "1",
                    "decision_rule": "csp",
                    "outcome": "no_match",
                }
            ]
        },
        selected=["security_headers"],
    )
    assert reconciled["status"] == "COMPLETE"

    cov = owner.update_coverage(
        reconciled,
        selected_checks=["security_headers"],
        frontier=pc.FrontierState.OPEN,
    )
    assert cov.requested_depth == pc.Depth.QUICK
    assert cov.fulfillment == pc.CoverageFulfillment.SATISFIED
    assert cov.full_fulfillment == pc.CoverageFulfillment.PARTIAL
    assert cov.known_required_count == 1
    assert cov.known_plan_fraction == 1.0

    owner.finish_execution("done")
    assert owner.execution_state.status == pc.Status.PARTIAL
    assert owner.execution_state.reason_code == "planned_depth_stop"


def test_selected_checks_alone_never_satisfy_full_and_unknown_denominator_is_null(tmp_path: Path):
    # compute_check_coverage の COMPLETE（全 check 選択済み）だけでは Full 完了にしない。
    sel_cov = check_coverage.compute_check_coverage(["xss", "sqli"], ["xss", "sqli"])
    assert sel_cov["coverage_status"] == "COMPLETE"

    owner = _owner(tmp_path, depth=pc.Depth.FULL, name="selected-only")
    cov = owner.update_coverage(
        None,
        selected_checks=sel_cov["selected"],
        frontier=pc.FrontierState.CLOSED,
    )
    assert cov.known_required_count is None
    assert cov.known_plan_fraction is None
    assert cov.full_fulfillment == pc.CoverageFulfillment.UNKNOWN
    assert "evidence_missing" in cov.gap_refs

    owner.finish_execution("done")
    assert owner.execution_state.status == pc.Status.PARTIAL

    # 未定義ルール（empty rules）や logging_failed でも未知分母=null・Full 未充足。
    empty_plan_rec = check_coverage.reconcile_evidence(
        planned={}, recorded={}, selected=["xss"], logging_failed=False
    )
    assert empty_plan_rec["status"] == "EVIDENCE_INCOMPLETE"
    work_refs, _, unknown_denom, gaps = reconcile_coverage_inputs(
        empty_plan_rec,
        selected_checks=["xss"],
        existing_work_refs=(),
        phase_visit_id="visit-1",
        frontier=pc.FrontierState.CLOSED,
    )
    assert unknown_denom is True
    assert "unknown_plan:xss" in gaps
    view = pc.compute_coverage_view(
        plan_revision=1,
        as_of_revision=1,
        requested_depth=pc.Depth.FULL,
        work_refs=work_refs,
        frontier=pc.FrontierState.CLOSED,
        known_required_unknown=unknown_denom,
        gap_refs=gaps,
    )
    assert not isinstance(view, pc.Rejection)
    assert view.known_required_count is None
    assert view.known_plan_fraction is None
    assert view.full_fulfillment == pc.CoverageFulfillment.UNKNOWN


def test_per_visit_outcomes_preserved_and_depth_expansion_does_not_rerun_old_decisions(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, name="expand")
    discover_visit_1 = owner.execution_state.phase_visit_id

    rec_quick = check_coverage.reconcile_evidence(
        planned={"hdr-1": {"check": "security_headers", "role": "discover", "rules": ["hsts"], "executed": True}},
        recorded={
            "hdr-1": [
                {
                    "check": "security_headers",
                    "role": "discover",
                    "decision_version": "1",
                    "decision_rule": "hsts",
                    "outcome": "no_match",
                }
            ]
        },
        selected=["security_headers"],
    )
    cov1 = owner.update_coverage(rec_quick, selected_checks=["security_headers"], frontier=pc.FrontierState.OPEN)
    assert cov1.required_counts.complete == 1
    assert len(owner.execution_state.work_refs) == 1
    hdr_work_id = owner.execution_state.work_refs[0].logical_id
    assert owner.execution_state.work_refs[0].phase_visit_id == discover_visit_1

    # pause → Full へ深さ拡張 → Explore へ進む。
    pause_res, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-pause-cov",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(pause_res, pc.CommandReceipt), pause_res
    up_res, _ = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-up-full",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(up_res, pc.CommandReceipt), up_res
    owner.advance_phase(pc.Phase.EXPLORE)
    explore_visit_1 = owner.execution_state.phase_visit_id
    assert explore_visit_1 != discover_visit_1

    # 旧 decision の再実行は明示 reject_completed=True で 0 送信拒否される。
    rerun = owner.admit_action(owner.make_work_ref(hdr_work_id), persist_intent=True, reject_completed=True)
    assert rerun.allowed is False
    assert rerun.reason_code == "work_already_completed"

    # 新たな Explore 側 decision を追加しても、旧 decision の phase_visit_id は元のまま保持される。
    rec_full = check_coverage.reconcile_evidence(
        planned={
            "hdr-1": {"check": "security_headers", "role": "discover", "rules": ["hsts"], "executed": True},
            "xss-1": {"check": "xss", "role": "attack", "rules": ["reflected"], "executed": True},
        },
        recorded={
            "hdr-1": [
                {
                    "check": "security_headers",
                    "role": "discover",
                    "decision_version": "1",
                    "decision_rule": "hsts",
                    "outcome": "no_match",
                }
            ],
            "xss-1": [
                {
                    "check": "xss",
                    "role": "attack",
                    "decision_version": "1",
                    "decision_rule": "reflected",
                    "outcome": "matched",
                }
            ],
        },
        selected=["security_headers", "xss"],
    )
    cov2 = owner.update_coverage(
        rec_full,
        selected_checks=["security_headers", "xss"],
        frontier=pc.FrontierState.CLOSED,
    )
    assert cov2.known_required_count == 2
    assert cov2.required_counts.complete == 2
    assert cov2.full_fulfillment == pc.CoverageFulfillment.SATISFIED

    by_id = {w.logical_id: w for w in owner.execution_state.work_refs}
    assert by_id[hdr_work_id].phase_visit_id == discover_visit_1
    other_ids = [lid for lid in by_id if lid != hdr_work_id]
    assert len(other_ids) == 1
    assert by_id[other_ids[0]].phase_visit_id == explore_visit_1

    # 過去 visit の outcome も上書きされていない。
    owner.advance_phase(pc.Phase.VALIDATE)
    owner.finish_execution("done")
    assert owner.execution_state.status == pc.Status.COMPLETED
    visit_outcomes = {v.visit_id: v.outcome for v in owner.execution_state.phase_visits}
    assert visit_outcomes[discover_visit_1] == pc.PhaseVisitOutcome.COMPLETED
    assert visit_outcomes[explore_visit_1] == pc.PhaseVisitOutcome.COMPLETED


def test_engine_sync_phase_coverage_uses_probe_ledger_and_respects_gaps(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.FULL, name="eng-cov")
    owner.advance_phase(pc.Phase.EXPLORE)
    owner.advance_phase(pc.Phase.VALIDATE)

    scan_dir = tmp_path / "eng-cov"
    ledger = ProbeLedger(scan_dir, owner.identity.scan_id)
    unit = ledger.expect("unit-xss-1", "xss", rules=["reflected"], role="attack")
    with ledger.unit_scope(unit):
        req_id = ledger.next_attempt_id()
        req = RequestRecord(method="GET", url=URL, transport=Transport.HTTPX)
        ledger.append(
            ProbeAttemptRecord(
                attempt_id=req_id,
                scan_id=owner.identity.scan_id,
                role=ProbeRole.ATTACK,
                actor="xss",
                check="xss",
                completion_unit=unit,
                record_kind="request",
                request=req,
            )
        )
        ledger.append(
            ProbeAttemptRecord(
                attempt_id=ledger.next_attempt_id(),
                scan_id=owner.identity.scan_id,
                role=ProbeRole.ATTACK,
                actor="xss",
                check="xss",
                completion_unit=unit,
                record_kind="observation",
                request_attempt_id=req_id,
                parent_id=req_id,
                request=req,
                response=ResponseRecord(status=200),
            )
        )
        ledger.append(
            ProbeAttemptRecord(
                attempt_id=ledger.next_attempt_id(),
                scan_id=owner.identity.scan_id,
                role=ProbeRole.ATTACK,
                actor="xss",
                check="xss",
                completion_unit=unit,
                record_kind="decision",
                request_attempt_id=req_id,
                parent_id=req_id,
                outcome=ProbeOutcome.NO_MATCH,
                decision_rule="reflected",
                decision_version="1",
            )
        )

    engine = ScanEngine(
        url=URL,
        checks=["xss"],
        llm_provider="none",
        phase_owner=owner,
        output_dir=str(scan_dir),
    )
    engine.probe_ledger = ledger
    engine.wave_errors = ["phase_document_not_judged"]
    engine._phase_authority_active = True
    engine._finish_phase_recording("done")

    # wave_errors の gap があるため Full SATISFIED には昇格せず PARTIAL に留まる。
    assert "phase_document_not_judged" in owner.execution_state.coverage.gap_refs
    assert owner.execution_state.coverage.full_fulfillment == pc.CoverageFulfillment.PARTIAL
    assert owner.execution_state.status == pc.Status.PARTIAL
    saved = cp.load_checkpoint(scan_dir).execution["coverage"]
    assert "phase_document_not_judged" in saved["gap_refs"]


def test_recording_only_coverage_projection_stays_unknown(tmp_path: Path):
    """記録専用 owner の coverage は update_coverage でも汚染されない。"""
    rec_owner = _owner(tmp_path, depth=pc.Depth.FULL, recording_only=True, name="rec-cov")
    before = rec_owner.read_only_projection()
    rec_owner.update_coverage(
        None,
        selected_checks=["xss"],
        frontier=pc.FrontierState.CLOSED,
    )
    assert rec_owner.read_only_projection() == before
    assert before["coverage"]["fulfillment"] == "unknown"


def test_gap_refs_allowlist_strips_urls_and_secrets_without_persisting_raw_text(tmp_path: Path):
    """gap_refs は固定理由コードと検査名のみ保存し、生 URL・資格情報・秘密を永続化しない。"""
    owner = _owner(tmp_path, depth=pc.Depth.FULL, name="rf9")
    owner.advance_phase(pc.Phase.EXPLORE)
    owner.advance_phase(pc.Phase.VALIDATE)
    scan_dir = tmp_path / "rf9"
    ledger = ProbeLedger(scan_dir, owner.identity.scan_id)
    ledger.manifest.note_gap("custom_gap:https://user:s3cr3t@secret.local/path?token=TOK999")

    engine = ScanEngine(url=URL, checks=["xss"], llm_provider="none", phase_owner=owner, output_dir=str(scan_dir))
    engine.probe_ledger = ledger
    engine.wave_errors = [
        "phase_custom:https://user:s3cr3t@internal.example.com/api?token=SECRET123",
        "llm_exhausted:stop:default:https://api.example.com/?api_key=sk-1234567890",
        "phase_document_not_judged",
    ]
    engine._phase_authority_active = True
    engine._finish_phase_recording("done")

    saved_gaps = cp.load_checkpoint(scan_dir).execution["coverage"]["gap_refs"]
    joined = " ".join(saved_gaps)
    for forbidden in ("https://", "s3cr3t", "SECRET123", "sk-1234567890", "TOK999", "internal.example.com", "secret.local"):
        assert forbidden not in joined
    assert "phase_document_not_judged" in saved_gaps
    assert any(g.startswith("phase_gap:") or g == "phase_error" for g in saved_gaps)


def test_planned_gaps_recomputed_head_parity_checked_and_sync_error_still_finalizes(tmp_path: Path):
    """計画 gap は毎回再計算、永続 gap は維持、head parity 検査、sync 例外時も安全終端化。"""
    import json

    # 1) Quick 段階の unknown_plan:xss は Full 拡張後の完全実行で消え、永続 gap は残る。
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, name="rf10-recomp")
    rec_quick = check_coverage.reconcile_evidence(
        planned={"hdr-1": {"check": "security_headers", "role": "discover", "rules": ["hsts"], "executed": True}},
        recorded={"hdr-1": [{"check": "security_headers", "role": "discover", "decision_version": "1", "decision_rule": "hsts", "outcome": "no_match"}]},
        selected=["security_headers", "xss"],
    )
    cov_q = owner.update_coverage(rec_quick, selected_checks=["security_headers", "xss"], frontier=pc.FrontierState.OPEN)
    assert "unknown_plan:xss" in cov_q.gap_refs

    owner.apply_command(pc.ControlCommand(
        command_id="cmd-rf10-pause", identity=owner.identity,
        expected_revision=owner.revision, kind=pc.ControlCommandKind.PAUSE,
    ))
    owner.apply_command(pc.ContinueWithDepthCommand(
        command_id="cmd-rf10-full", identity=owner.identity,
        expected_revision=owner.revision, expected_plan_revision=owner.execution_state.plan_revision,
        phase_visit_id=owner.execution_state.phase_visit_id, target_depth=pc.Depth.FULL,
    ))
    rec_full = check_coverage.reconcile_evidence(
        planned={
            "hdr-1": {"check": "security_headers", "role": "discover", "rules": ["hsts"], "executed": True},
            "xss-1": {"check": "xss", "role": "attack", "rules": ["reflected"], "executed": True},
        },
        recorded={
            "hdr-1": [{"check": "security_headers", "role": "discover", "decision_version": "1", "decision_rule": "hsts", "outcome": "no_match"}],
            "xss-1": [{"check": "xss", "role": "attack", "decision_version": "1", "decision_rule": "reflected", "outcome": "no_match"}],
        },
        selected=["security_headers", "xss"],
    )
    cov_f = owner.update_coverage(rec_full, selected_checks=["security_headers", "xss"], frontier=pc.FrontierState.CLOSED)
    assert "unknown_plan:xss" not in cov_f.gap_refs
    assert cov_f.full_fulfillment == pc.CoverageFulfillment.SATISFIED

    # 永続 gap (llm_budget:scan_budget) は再計算後も保持される。
    owner.record_llm_budget_exhausted("scan_budget", ("llm_tokens",))
    cov_after = owner.update_coverage(rec_full, selected_checks=["security_headers", "xss"], frontier=pc.FrontierState.CLOSED)
    assert "llm_budget:scan_budget" in cov_after.gap_refs
    assert cov_after.full_fulfillment == pc.CoverageFulfillment.PARTIAL

    # 2) stale head epoch では update_coverage / record_llm_budget_exhausted が head を上書きしない。
    owner_stale = _owner(tmp_path, depth=pc.Depth.FULL, name="rf10-stale")
    head_path = tmp_path / ".phase_lineages" / f"{owner_stale.lineage_id}.head.json"
    ptr = json.loads(head_path.read_text(encoding="utf-8"))
    ptr["owner_epoch"] = 99
    head_path.write_text(json.dumps(ptr), encoding="utf-8")
    owner_stale.update_coverage(rec_full, selected_checks=["security_headers", "xss"], frontier=pc.FrontierState.CLOSED)
    assert json.loads(head_path.read_text(encoding="utf-8"))["owner_epoch"] == 99
    owner_stale.record_llm_budget_exhausted("scan_budget", ("llm_tokens",))
    assert json.loads(head_path.read_text(encoding="utf-8"))["owner_epoch"] == 99

    # 3) _sync_phase_coverage 例外時でも finish_execution が走り安全側 PARTIAL で終端化する。
    owner_err = _owner(tmp_path, depth=pc.Depth.FULL, name="rf10-err")
    owner_err.advance_phase(pc.Phase.EXPLORE)
    owner_err.advance_phase(pc.Phase.VALIDATE)
    engine_err = ScanEngine(url=URL, checks=["xss"], llm_provider="none", phase_owner=owner_err, output_dir=str(tmp_path / "rf10-err"))

    class _BrokenLedger:
        manifest = None
        evidence_incomplete = False

        def completion_summary(self, *_a, **_kw):
            raise RuntimeError("ledger broken")

    engine_err.probe_ledger = _BrokenLedger()
    engine_err._phase_authority_active = True
    engine_err._finish_phase_recording("done")
    assert owner_err.execution_state.status == pc.Status.PARTIAL
    assert "phase_coverage_sync_failed" in engine_err.wave_errors
