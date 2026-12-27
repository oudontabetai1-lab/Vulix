"""フェーズ・深度実行契約（wscan.phase_contract）の純粋反証テストスイート。"""
from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError, replace
import inspect
import json
import math
from pathlib import Path

import pytest

import wscan.phase_contract as pc
from wscan.phase_contract import (
    ActionDecision,
    Actor,
    ArtifactKind,
    ArtifactRef,
    ArtifactValidity,
    BoundaryAction,
    BoundaryPlanDirective,
    BoundaryPlanUpdate,
    BoundaryPlanUpdateKind,
    BoundaryReachedCommand,
    BoundaryRule,
    BudgetSnapshot,
    CloseToFinalizeCommand,
    CompleteFinalizeCommand,
    ConfirmationDecision,
    ConfirmationRecord,
    ControlCommand,
    ControlCommandKind,
    ControlIntent,
    CoverageFulfillment,
    DEFAULT_CONFIRMATION_TIMEOUT_SECONDS,
    Depth,
    DepthBounds,
    EXECUTION_SCHEMA_VERSION,
    ExecutionIdentity,
    ExecutionSpec,
    ExecutionState,
    ExpireConfirmationCommand,
    FrontierState,
    GuardFacts,
    HistoryProvenance,
    LineageHeadFacts,
    Mode,
    Phase,
    PhaseHistorySummary,
    PhaseSummary,
    PhaseVisit,
    PhaseVisitOutcome,
    Receipt,
    ReceiptState,
    Rejection,
    ResumeCursor,
    SideEffectClass,
    SourceEligibilityResult,
    SourceEvidenceFacts,
    SourceRef,
    SpecCapabilities,
    StartIntent,
    StartIntentKind,
    StateDelta,
    Status,
    Transition,
    TransitionOutcome,
    WorkRef,
    WorkState,
    apply_state_delta,
    can_auto_revisit_phase,
    classify_operation,
    command_fingerprint,
    compute_capped_confirmation_ttl,
    compute_coverage_view,
    evaluate_action,
    evaluate_source_eligibility,
    reconcile_continuation_visits,
    reduce_command,
    resolve_default_spec_preserving_settings,
    validate_phase_history,
    validate_spec,
    validate_start_intent,
)


# ---------------------------------------------------------------------------
# 共通フィクスチャ生成ヘルパー（公開リポジトリ安全な不透明 ID のみ使用）
# ---------------------------------------------------------------------------


def _all_auto_boundaries() -> list[dict[str, str]]:
    return [
        {"after": "prepare", "action": "auto"},
        {"after": "discover", "action": "auto"},
        {"after": "explore", "action": "auto"},
        {"after": "validate", "action": "auto"},
    ]


def _make_identity(
    scan_id: str = "scan-a",
    exec_id: str = "exec-a",
    lineage_id: str = "lineage-1",
    owner_epoch: int = 1,
) -> ExecutionIdentity:
    return ExecutionIdentity(
        scan_id=scan_id,
        run_id=exec_id,
        lineage_id=lineage_id,
        owner_epoch=owner_epoch,
    )


def _make_artifact(
    artifact_id: str,
    kind: ArtifactKind,
    *,
    producer: ExecutionIdentity | None = None,
    phase_visit_id: str = "visit-p1",
    validity: ArtifactValidity = ArtifactValidity.READY,
) -> ArtifactRef:
    return ArtifactRef(
        artifact_id=artifact_id,
        kind=kind,
        producer=producer or _make_identity(),
        phase_visit_id=phase_visit_id,
        plan_revision=1,
        policy_revision="policy-1",
        auth_context_id="auth-1",
        evidence_cursor="cursor-1",
        validity=validity,
    )


def _make_running_state(
    *,
    identity: ExecutionIdentity | None = None,
    spec: ExecutionSpec | None = None,
    phase: Phase = Phase.DISCOVER,
    visit_id: str = "visit-d1",
    revision: int = 1,
    plan_revision: int = 1,
    provenance: HistoryProvenance = HistoryProvenance.CANONICAL,
    work_refs: tuple[WorkRef, ...] = (),
) -> ExecutionState:
    ident = identity or _make_identity()
    resolved_spec = spec or validate_spec(None, SpecCapabilities())
    assert isinstance(resolved_spec, ExecutionSpec)
    enter_snap = SourceRef(
        scan_id=ident.scan_id,
        run_id=ident.run_id,
        revision=revision,
        phase_visit_id=visit_id,
    )
    visit = PhaseVisit(
        visit_id=visit_id,
        identity=ident,
        phase=phase,
        entered_revision=revision,
        exited_revision=None,
        entered_snapshot=enter_snap,
        exited_snapshot=None,
        outcome=PhaseVisitOutcome.ACTIVE,
        reason_code=None,
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    enter_trans = Transition(
        transition_id=f"tr-enter-{visit_id}",
        identity=ident,
        committed_revision=revision,
        from_visit_id=None,
        to_visit_id=visit_id,
        outcome=TransitionOutcome.ENTERED,
        reason_code="initial_entry",
        boundary_decision_ref=None,
        artifact_refs=(),
    )
    return ExecutionState(
        schema_version=EXECUTION_SCHEMA_VERSION,
        identity=ident,
        revision=revision,
        plan_revision=plan_revision,
        spec=resolved_spec,
        source=None,
        inherited_head=None,
        previous_commit=None,
        phase=phase,
        phase_visit_id=visit_id,
        phase_visits=(visit,),
        phase_transitions=(enter_trans,),
        phase_history_provenance=provenance,
        status=Status.RUNNING,
        reason_code=None,
        resume_cursor=None,
        admission_closed=False,
        control_intent=None,
        boundary_plan_update=None,
        pending_confirmation=None,
        work_refs=work_refs,
        artifact_refs=(),
        budget_ref="budget-ledger-1",
        coverage=None,
        receipts={},
    )


def _valid_facts(
    *,
    owner_epoch: int = 1,
    now_utc: float = 10_000.0,
    now_monotonic: float = 500.0,
    **overrides,
) -> GuardFacts:
    base = GuardFacts(
        current_owner_epoch=owner_epoch,
        now_utc=now_utc,
        now_monotonic=now_monotonic,
        policy_revision="policy-1",
        scope_revision="scope-1",
        budget_revision="budget-1",
        auth_context_id="auth-1",
        decided_by="operator-1",
    )
    return replace(base, **overrides)


# ---------------------------------------------------------------------------
# 1. 純粋性・不変性・JSON バイト等価性
# ---------------------------------------------------------------------------


def test_module_imports_only_pure_stdlib() -> None:
    """wscan.phase_contract はドライバ・I/O・壁時計・乱数・ロックを一切 import しない。"""
    source_path = Path(inspect.getfile(pc))
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {
        "wscan",
        "os",
        "sys",
        "pathlib",
        "time",
        "datetime",
        "random",
        "secrets",
        "uuid",
        "threading",
        "multiprocessing",
        "asyncio",
        "socket",
        "subprocess",
        "httpx",
        "playwright",
        "fastapi",
    }
    assert imported.isdisjoint(forbidden), f"forbidden imports found: {imported & forbidden}"


def test_shapes_are_deeply_immutable_and_json_fixtures_stay_byte_equivalent() -> None:
    """入力 JSON フィクスチャは処理前後でバイト一致し、返却された型も不変である。"""
    raw_spec_json = json.dumps(
        {
            "schema_version": 1,
            "depth": "full",
            "start_phase": "prepare",
            "end_phase": "finalize",
            "boundaries": _all_auto_boundaries(),
        },
        sort_keys=True,
    )
    raw_spec = json.loads(raw_spec_json)
    spec = validate_spec(raw_spec, SpecCapabilities())
    assert isinstance(spec, ExecutionSpec)
    assert json.dumps(raw_spec, sort_keys=True) == raw_spec_json

    with pytest.raises(FrozenInstanceError):
        spec.depth = Depth.QUICK  # type: ignore[misc]

    raw_intent_json = json.dumps(
        {
            "command_id": "cmd-start-1",
            "kind": "start",
            "execution": raw_spec,
            "source": None,
            "rerun_phase": None,
            "config": {"checks": ["xss", "sqli"], "nested": {"limit": 10}},
        },
        sort_keys=True,
    )
    raw_intent = json.loads(raw_intent_json)
    intent = validate_start_intent(raw_intent)
    assert isinstance(intent, StartIntent)
    assert json.dumps(raw_intent, sort_keys=True) == raw_intent_json

    # 入力側を後から破壊しても返却済みの StartIntent は変化しない。
    raw_intent["config"]["checks"].append("mutated")
    assert intent.config["checks"] == ("xss", "sqli")
    with pytest.raises(TypeError):
        intent.config["nested"]["limit"] = 999  # type: ignore[index]

    # reduce_command の入力 dict もバイト一致を保つ。
    state = _make_running_state()
    raw_cmd_json = json.dumps(
        {
            "command_id": "cmd-pause-1",
            "identity": {
                "scan_id": "scan-a",
                "run_id": "exec-a",
                "lineage_id": "lineage-1",
                "owner_epoch": 1,
            },
            "expected_revision": 1,
            "kind": "pause",
            "phase_visit_id": None,
            "confirmation_id": None,
        },
        sort_keys=True,
    )
    raw_cmd = json.loads(raw_cmd_json)
    delta = reduce_command(state, raw_cmd, _valid_facts())
    assert isinstance(delta, StateDelta)
    assert json.dumps(raw_cmd, sort_keys=True) == raw_cmd_json
    assert state.revision == 1
    assert state.admission_closed is False


# ---------------------------------------------------------------------------
# 2. 未知フィールド・未知 enum・bool-as-int・非有限数値・偽造/欠損参照の拒否
# ---------------------------------------------------------------------------


def test_reject_unknown_fields_enums_bool_as_int_nonfinite_and_forged_refs() -> None:
    # 未知フィールド（spec / boundary rule / capabilities / intent / command / plan update）
    bad_spec = {
        "schema_version": 1,
        "depth": "full",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries(),
        "extra_flag": True,
    }
    res = validate_spec(bad_spec, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # 未知 enum
    bad_enum_spec = {
        "schema_version": 1,
        "depth": "deepest",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries(),
    }
    res = validate_spec(bad_enum_spec, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # bool-as-int（schema_version=True, depth_bounds に bool, revision=True, expected_revision=False）
    bool_ver_spec = {
        "schema_version": True,
        "depth": "full",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries(),
    }
    res = validate_spec(bool_ver_spec, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    quick_spec = {
        "schema_version": 1,
        "depth": "quick",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries(),
    }
    bool_bounds_caps = SpecCapabilities(
        depth_bounds=DepthBounds(
            target_requests=True,  # type: ignore[arg-type]
            active_seconds=30.0,
            work_steps=10,
            concurrency=2,
        )
    )
    res = validate_spec(quick_spec, bool_bounds_caps)
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # 非有限数値（NaN / +Inf / -Inf）
    for bad_num in (math.nan, math.inf, -math.inf):
        nan_caps = SpecCapabilities(
            depth_bounds=DepthBounds(
                target_requests=10,
                active_seconds=bad_num,
                work_steps=10,
                concurrency=2,
            )
        )
        res = validate_spec(quick_spec, nan_caps)
        assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

        intent_nan = validate_start_intent(
            {
                "command_id": "cmd-nan",
                "kind": "start",
                "execution": None,
                "source": None,
                "rerun_phase": None,
                "config": {"timeout": bad_num},
            }
        )
        assert isinstance(intent_nan, Rejection) and intent_nan.reason_code == "invalid_start_intent"

    # 欠損・部分破損の明示 spec は修復しない
    partial_spec = {
        "schema_version": 1,
        "depth": "full",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": [{"after": "prepare", "action": "auto"}],
    }
    res = validate_spec(partial_spec, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # finalize に境界規則を付けるのを拒否
    finalize_rule_spec = {
        "schema_version": 1,
        "depth": "full",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries() + [{"after": "finalize", "action": "stop"}],
    }
    res = validate_spec(finalize_rule_spec, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # start_phase > end_phase の拒否
    reversed_span = {
        "schema_version": 1,
        "depth": "full",
        "start_phase": "validate",
        "end_phase": "discover",
        "boundaries": _all_auto_boundaries(),
    }
    res = validate_spec(reversed_span, SpecCapabilities())
    assert isinstance(res, Rejection) and res.reason_code == "invalid_spec"

    # 偽造パス ID・bool revision・権限密輸フィールドを拒否
    forged_source_intent = validate_start_intent(
        {
            "command_id": "cmd-forged",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": {
                "scan_id": "../escape",
                "run_id": "exec-a",
                "revision": 1,
                "phase_visit_id": None,
            },
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(forged_source_intent, Rejection) and forged_source_intent.reason_code == "identity_mismatch"

    bool_rev_source = validate_start_intent(
        {
            "command_id": "cmd-bool-rev",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": {
                "scan_id": "scan-a",
                "run_id": "exec-a",
                "revision": True,
                "phase_visit_id": None,
            },
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(bool_rev_source, Rejection) and bool_rev_source.reason_code == "invalid_start_intent"

    smuggled_intent = validate_start_intent(
        {
            "command_id": "cmd-smuggle",
            "kind": "start",
            "execution": None,
            "source": None,
            "rerun_phase": None,
            "config": {},
            "actor": "human",
            "policy_revision": "elevated",
        }
    )
    assert isinstance(smuggled_intent, Rejection) and smuggled_intent.reason_code == "invalid_start_intent"

    # ControlCommand での bool expected_revision / 密輸フィールド拒否
    state = _make_running_state()
    bad_ctrl = reduce_command(
        state,
        {
            "command_id": "cmd-bad-ctrl",
            "identity": {
                "scan_id": "scan-a",
                "run_id": "exec-a",
                "lineage_id": "lineage-1",
                "owner_epoch": 1,
            },
            "expected_revision": True,
            "kind": "pause",
        },
        _valid_facts(),
    )
    assert isinstance(bad_ctrl, Rejection) and bad_ctrl.reason_code == "invalid_command"

    smuggled_ctrl = reduce_command(
        state,
        {
            "command_id": "cmd-smuggle-ctrl",
            "identity": {
                "scan_id": "scan-a",
                "run_id": "exec-a",
                "lineage_id": "lineage-1",
                "owner_epoch": 1,
            },
            "expected_revision": 1,
            "kind": "pause",
            "config": {"checks": ["all"]},
        },
        _valid_facts(),
    )
    assert isinstance(smuggled_ctrl, Rejection) and smuggled_ctrl.reason_code == "invalid_command"

    # 非有限な GuardFacts 数値拒否
    nan_facts_res = reduce_command(
        state,
        ControlCommand(
            command_id="cmd-nan-facts",
            identity=state.identity,
            expected_revision=1,
            kind=ControlCommandKind.PAUSE,
        ),
        _valid_facts(now_utc=math.nan),
    )
    assert isinstance(nan_facts_res, Rejection) and nan_facts_res.reason_code == "invalid_command"


def test_quick_and_adaptive_require_finite_positive_bounds_and_llm_limits() -> None:
    adaptive_raw = {
        "schema_version": 1,
        "depth": "adaptive",
        "start_phase": "prepare",
        "end_phase": "finalize",
        "boundaries": _all_auto_boundaries(),
    }
    # 上限なしは拒否
    assert isinstance(validate_spec(adaptive_raw, SpecCapabilities()), Rejection)

    # LLM 補助有効時に llm_tokens / llm_cost_usd 欠損は拒否
    caps_missing_llm = SpecCapabilities(
        depth_bounds=DepthBounds(target_requests=50, active_seconds=120.0, work_steps=20, concurrency=2),
        llm_evidence_assist=True,
    )
    assert isinstance(validate_spec(adaptive_raw, caps_missing_llm), Rejection)

    # 有限正値を揃えれば受理
    caps_ok = SpecCapabilities(
        depth_bounds=DepthBounds(
            target_requests=50,
            active_seconds=120.0,
            work_steps=20,
            concurrency=2,
            llm_tokens=2000,
            llm_cost_usd=0.5,
        ),
        llm_evidence_assist=True,
    )
    spec = validate_spec(adaptive_raw, caps_ok)
    assert isinstance(spec, ExecutionSpec) and spec.depth == Depth.ADAPTIVE


# ---------------------------------------------------------------------------
# 3. 不在/False のレガシー review 既定と Full での明示選択保持
# ---------------------------------------------------------------------------


def test_legacy_review_defaults_and_full_preserves_explicit_settings() -> None:
    # 不在・False のレガシー review は余計な確認プロンプトを追加しない。
    default_absent = validate_spec(None, SpecCapabilities())
    assert isinstance(default_absent, ExecutionSpec)
    assert default_absent.depth == Depth.FULL
    assert default_absent.start_phase == Phase.PREPARE
    assert default_absent.end_phase == Phase.FINALIZE
    assert default_absent.boundary_for(Phase.DISCOVER) == BoundaryAction.AUTO
    assert default_absent.plan_review_required is False

    default_false = validate_spec(
        None,
        SpecCapabilities(legacy_crawl_review=False, legacy_plan_review=False),
    )
    assert isinstance(default_false, ExecutionSpec)
    assert default_false.boundary_for(Phase.DISCOVER) == BoundaryAction.AUTO
    assert default_false.plan_review_required is False

    # 明示的に True のレガシー crawl/plan review は既定解決後も保持される。
    default_true = validate_spec(
        None,
        SpecCapabilities(legacy_crawl_review=True, legacy_plan_review=True),
    )
    assert isinstance(default_true, ExecutionSpec)
    assert default_true.boundary_for(Phase.DISCOVER) == BoundaryAction.CONFIRM
    assert default_true.plan_review_required is True

    # Explore の plan_review_required=True は auto 境界でも迂回できない。
    explore_state = _make_running_state(spec=default_true, phase=Phase.EXPLORE, visit_id="visit-e1")
    bypass_attempt = reduce_command(
        explore_state,
        BoundaryReachedCommand(
            command_id="cmd-bypass-plan-review",
            identity=explore_state.identity,
            expected_revision=1,
            phase_visit_id="visit-e1",
            target_phase=Phase.VALIDATE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="explore_done",
            next_visit_id="visit-v1",
            exit_transition_id="tr-ex-e1",
            enter_transition_id="tr-en-v1",
        ),
        _valid_facts(plan_review_completed=False),
    )
    assert isinstance(bypass_attempt, Rejection) and bypass_attempt.reason_code == "approval_required"

    # Full 既定解決は明示的な無効設定・制限・除外・LLM 無効を一切上書きしない。
    explicit_settings = {
        "checks": ["xss"],
        "disabled_checks": ["sqli", "os"],
        "llm_provider": "none",
        "max_pages": 25,
        "exclude_paths": ["/admin/delete"],
        "allow_state_changing": False,
    }
    raw_before = json.dumps(explicit_settings, sort_keys=True)
    resolved = resolve_default_spec_preserving_settings(explicit_settings, SpecCapabilities())
    assert not isinstance(resolved, Rejection)
    spec, preserved = resolved
    assert spec.depth == Depth.FULL
    assert preserved["checks"] == ("xss",)
    assert preserved["disabled_checks"] == ("sqli", "os")
    assert preserved["llm_provider"] == "none"
    assert preserved["max_pages"] == 25
    assert preserved["exclude_paths"] == ("/admin/delete",)
    assert preserved["allow_state_changing"] is False
    assert json.dumps(explicit_settings, sort_keys=True) == raw_before


# ---------------------------------------------------------------------------
# 4. 選択スパンと省略フェーズ再訪の禁止（ローカル Finalize は常に許可）
# ---------------------------------------------------------------------------


def test_selected_span_blocks_omitted_phase_revisits_but_allows_local_finalize() -> None:
    explore_only = validate_spec(
        {
            "schema_version": 1,
            "depth": "full",
            "start_phase": "explore",
            "end_phase": "explore",
            "boundaries": _all_auto_boundaries(),
        },
        SpecCapabilities(),
    )
    assert isinstance(explore_only, ExecutionSpec)
    assert can_auto_revisit_phase(explore_only, Phase.DISCOVER) is False
    assert can_auto_revisit_phase(explore_only, Phase.VALIDATE) is False
    assert can_auto_revisit_phase(explore_only, Phase.FINALIZE) is True

    state = _make_running_state(spec=explore_only, phase=Phase.EXPLORE, visit_id="visit-e1")

    # 省略された Discover への自動再訪を拒否
    revisit_discover = reduce_command(
        state,
        BoundaryReachedCommand(
            command_id="cmd-revisit-d",
            identity=state.identity,
            expected_revision=1,
            phase_visit_id="visit-e1",
            target_phase=Phase.DISCOVER,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="new_surface",
            next_visit_id="visit-d2",
            exit_transition_id="tr-ex-e1",
            enter_transition_id="tr-en-d2",
        ),
        _valid_facts(),
    )
    assert isinstance(revisit_discover, Rejection) and revisit_discover.reason_code == "invalid_transition"

    # 省略された Validate への進行も拒否
    advance_validate = reduce_command(
        state,
        BoundaryReachedCommand(
            command_id="cmd-adv-v",
            identity=state.identity,
            expected_revision=1,
            phase_visit_id="visit-e1",
            target_phase=Phase.VALIDATE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="explore_done",
            next_visit_id="visit-v1",
            exit_transition_id="tr-ex-e1",
            enter_transition_id="tr-en-v1",
        ),
        _valid_facts(),
    )
    assert isinstance(advance_validate, Rejection) and advance_validate.reason_code == "invalid_transition"

    # ローカル Finalize への遷移は選択スパンにかかわらず常に許可
    to_finalize = reduce_command(
        state,
        BoundaryReachedCommand(
            command_id="cmd-fin",
            identity=state.identity,
            expected_revision=1,
            phase_visit_id="visit-e1",
            target_phase=Phase.FINALIZE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="explore_span_done",
            next_visit_id="visit-f1",
            exit_transition_id="tr-ex-e1",
            enter_transition_id="tr-en-f1",
        ),
        _valid_facts(),
    )
    assert isinstance(to_finalize, StateDelta)
    assert to_finalize.phase == Phase.FINALIZE
    assert to_finalize.phase_visit_id == "visit-f1"


# ---------------------------------------------------------------------------
# 5. 即時制御コマンド vs 計画境界更新（BoundaryPlanUpdate）
# ---------------------------------------------------------------------------


def test_immediate_control_vs_boundary_plan_update_and_pause_idempotency() -> None:
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    work = WorkRef(
        logical_id="unit-1",
        adapter="normal",
        phase_visit_id="visit-d1",
        actor=Actor.SCANNER,
        strategy_id="crawl_basic",
        dependency_refs=(),
        attempt_refs=(),
        state=WorkState.PLANNED,
        reason_code=None,
    )

    # 1) BoundaryPlanUpdate(STOP) は即時停止せず、現在フェーズ作業の継続を許可する。
    plan_upd = BoundaryPlanUpdate(
        command_id="cmd-plan-stop",
        identity=state.identity,
        expected_revision=1,
        phase_visit_id="visit-d1",
        kind=BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
        boundary_action=BoundaryAction.STOP,
        expected_plan_revision=1,
    )
    d_plan = reduce_command(state, plan_upd, _valid_facts())
    assert isinstance(d_plan, StateDelta)
    assert d_plan.admission_closed is False
    assert d_plan.status == Status.RUNNING
    assert d_plan.control_intent is None
    assert d_plan.pending_confirmation is None
    assert d_plan.next_plan_revision == 2
    assert d_plan.boundary_plan_update is not None
    assert d_plan.boundary_plan_update.ui_notice == "current phase work continues"

    state_planned = apply_state_delta(state, d_plan)
    # 現在訪問の承認済み作業は依然としてゲートを通過する。
    assert evaluate_action(state_planned, work, _valid_facts()).allowed is True

    # 出口到達時: 次フェーズ（Explore）への進行は planned_boundary_stop で拒否される。
    blocked_next = reduce_command(
        state_planned,
        BoundaryReachedCommand(
            command_id="cmd-try-explore",
            identity=state_planned.identity,
            expected_revision=2,
            phase_visit_id="visit-d1",
            target_phase=Phase.EXPLORE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            next_visit_id="visit-e1",
            exit_transition_id="tr-ex-d1",
            enter_transition_id="tr-en-e1",
        ),
        _valid_facts(),
    )
    assert isinstance(blocked_next, Rejection) and blocked_next.reason_code == "planned_boundary_stop"

    # 一方 Finalize へは原子的に遷移し、送信フェンスを閉じる。
    stopped_fin = reduce_command(
        state_planned,
        BoundaryReachedCommand(
            command_id="cmd-stop-finalize",
            identity=state_planned.identity,
            expected_revision=2,
            phase_visit_id="visit-d1",
            target_phase=Phase.FINALIZE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            next_visit_id="visit-f1",
            exit_transition_id="tr-ex-d1",
            enter_transition_id="tr-en-f1",
        ),
        _valid_facts(),
    )
    assert isinstance(stopped_fin, StateDelta)
    assert stopped_fin.admission_closed is True
    assert stopped_fin.phase == Phase.FINALIZE

    # 2) 後続の即時 STOP_AT_SAFE_BOUNDARY は BoundaryPlanUpdate を上書きし即座にフェンスを張る。
    d_imm_stop = reduce_command(
        state_planned,
        ControlCommand(
            command_id="cmd-imm-stop",
            identity=state_planned.identity,
            expected_revision=2,
            kind=ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
        ),
        _valid_facts(),
    )
    assert isinstance(d_imm_stop, StateDelta)
    assert d_imm_stop.admission_closed is True
    assert d_imm_stop.status == Status.STOPPING
    assert d_imm_stop.boundary_plan_update is None
    assert d_imm_stop.control_intent is not None
    assert d_imm_stop.control_intent.kind == ControlCommandKind.STOP_AT_SAFE_BOUNDARY
    state_fenced = apply_state_delta(state_planned, d_imm_stop)
    assert evaluate_action(state_fenced, work, _valid_facts()).allowed is False

    # 3) PAUSE の重複コマンド（新 ID）はトグルせず PAUSED のまま維持する。
    d_p1 = reduce_command(
        state,
        ControlCommand(
            command_id="cmd-pause-a",
            identity=state.identity,
            expected_revision=1,
            kind=ControlCommandKind.PAUSE,
        ),
        _valid_facts(in_flight_actions=0),
    )
    assert isinstance(d_p1, StateDelta) and d_p1.status == Status.PAUSED and d_p1.admission_closed is True
    s_paused = apply_state_delta(state, d_p1)

    d_p2 = reduce_command(
        s_paused,
        ControlCommand(
            command_id="cmd-pause-b",
            identity=s_paused.identity,
            expected_revision=2,
            kind=ControlCommandKind.PAUSE,
        ),
        _valid_facts(in_flight_actions=0),
    )
    assert isinstance(d_p2, StateDelta) and d_p2.status == Status.PAUSED and d_p2.admission_closed is True


# ---------------------------------------------------------------------------
# 6. 上限 600 秒確認（到達時のみ生成）と拒否・期限切れ・再起動・切断のフェイルクローズ
# ---------------------------------------------------------------------------


def test_capped_600s_confirmation_only_at_reached_boundary_and_fail_closed() -> None:
    assert compute_capped_confirmation_ttl() == 600.0
    assert compute_capped_confirmation_ttl(grant_remaining_seconds=180, session_remaining_seconds=900) == 180.0
    assert compute_capped_confirmation_ttl(grant_remaining_seconds=900, session_remaining_seconds=120) == 120.0
    assert isinstance(compute_capped_confirmation_ttl(default_seconds=601), Rejection)
    assert isinstance(compute_capped_confirmation_ttl(grant_remaining_seconds=0), Rejection)
    assert isinstance(compute_capped_confirmation_ttl(grant_remaining_seconds=math.nan), Rejection)
    assert isinstance(compute_capped_confirmation_ttl(grant_remaining_seconds=True), Rejection)  # type: ignore[arg-type]

    # BoundaryPlanUpdate(CONFIRM) の受理時点では確認プロンプトを生成しない。
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    d_upd = reduce_command(
        state,
        BoundaryPlanUpdate(
            command_id="cmd-plan-confirm",
            identity=state.identity,
            expected_revision=1,
            phase_visit_id="visit-d1",
            kind=BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
            boundary_action=BoundaryAction.CONFIRM,
            expected_plan_revision=1,
        ),
        _valid_facts(),
    )
    assert isinstance(d_upd, StateDelta)
    assert d_upd.pending_confirmation is None
    assert d_upd.status == Status.RUNNING
    s2 = apply_state_delta(state, d_upd)

    # 境界到達時に初めて上限 600 秒（ここでは grant 150 秒で切り詰め）の確認を生成。
    d_wait = reduce_command(
        s2,
        BoundaryReachedCommand(
            command_id="cmd-reach-discover-exit",
            identity=s2.identity,
            expected_revision=2,
            phase_visit_id="visit-d1",
            target_phase=Phase.EXPLORE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            confirmation_id="conf-1",
            waiting_transition_id="tr-wait-1",
        ),
        _valid_facts(now_utc=10_000.0, now_monotonic=500.0, grant_remaining_seconds=150.0),
    )
    assert isinstance(d_wait, StateDelta)
    assert d_wait.status == Status.WAITING_FOR_HUMAN
    assert d_wait.admission_closed is True
    assert d_wait.pending_confirmation is not None
    assert d_wait.pending_confirmation.expires_at_utc == 10_150.0
    assert d_wait.pending_confirmation.monotonic_deadline == 650.0
    s_wait = apply_state_delta(s2, d_wait)
    assert s_wait.phase_visits[0].outcome == PhaseVisitOutcome.WAITING
    assert s_wait.phase_visits[0].exited_revision is None

    confirm_cmd = ControlCommand(
        command_id="cmd-confirm-1",
        identity=s_wait.identity,
        expected_revision=3,
        kind=ControlCommandKind.CONFIRM_BOUNDARY,
        phase_visit_id="visit-d1",
        confirmation_id="conf-1",
    )

    # 期限切れ (UTC / monotonic)・再起動・切断・時計逆行はいずれも絶対に承認しない。
    for bad_facts in (
        _valid_facts(now_utc=10_150.0, now_monotonic=550.0),
        _valid_facts(now_utc=10_050.0, now_monotonic=650.0),
        _valid_facts(now_utc=10_050.0, now_monotonic=550.0, restarted=True),
        _valid_facts(now_utc=10_050.0, now_monotonic=550.0, disconnected=True),
        _valid_facts(now_utc=10_050.0, now_monotonic=550.0, clock_uncertain_or_backward=True),
    ):
        rej = reduce_command(s_wait, confirm_cmd, bad_facts)
        assert isinstance(rej, Rejection) and rej.reason_code == "approval_expired"

    # ExpireConfirmationCommand は EXPIRED を記録し、現在訪問を待機・ブロックのまま保持する。
    d_exp = reduce_command(
        s_wait,
        ExpireConfirmationCommand(
            command_id="cmd-expire-1",
            identity=s_wait.identity,
            expected_revision=3,
            confirmation_id="conf-1",
            transition_id="tr-exp-1",
        ),
        _valid_facts(now_utc=10_200.0, now_monotonic=700.0),
    )
    assert isinstance(d_exp, StateDelta)
    assert d_exp.status == Status.WAITING_FOR_HUMAN
    assert d_exp.admission_closed is True
    assert d_exp.pending_confirmation is not None
    assert d_exp.pending_confirmation.decision == ConfirmationDecision.EXPIRED
    assert d_exp.updated_visits == ()

    # REFUSE_BOUNDARY は REFUSED を記録し、成功終了を捏造せず、後続承認も拒否する。
    d_ref = reduce_command(
        s_wait,
        ControlCommand(
            command_id="cmd-refuse-1",
            identity=s_wait.identity,
            expected_revision=3,
            kind=ControlCommandKind.REFUSE_BOUNDARY,
            phase_visit_id="visit-d1",
            confirmation_id="conf-1",
        ),
        _valid_facts(transition_id="tr-ref-1"),
    )
    assert isinstance(d_ref, StateDelta)
    assert d_ref.status == Status.WAITING_FOR_HUMAN
    assert d_ref.admission_closed is True
    assert d_ref.pending_confirmation is not None
    assert d_ref.pending_confirmation.decision == ConfirmationDecision.REFUSED
    s_refused = apply_state_delta(s_wait, d_ref)
    assert s_refused.phase_visits[0].outcome == PhaseVisitOutcome.WAITING

    after_refusal = reduce_command(
        s_refused,
        ControlCommand(
            command_id="cmd-confirm-after-refuse",
            identity=s_refused.identity,
            expected_revision=4,
            kind=ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id="visit-d1",
            confirmation_id="conf-1",
        ),
        _valid_facts(now_utc=10_050.0, now_monotonic=550.0),
    )
    assert isinstance(after_refusal, Rejection) and after_refusal.reason_code == "approval_refused"

    # 有効期限内・同一計画/方針/認証での承認は原子的に旧訪問を閉じ新訪問を開始する。
    d_app = reduce_command(
        s_wait,
        confirm_cmd,
        _valid_facts(
            now_utc=10_050.0,
            now_monotonic=550.0,
            transition_id="tr-app-1",
            next_visit_id="visit-e1",
            exit_transition_id="tr-ex-d1",
            enter_transition_id="tr-en-e1",
        ),
    )
    assert isinstance(d_app, StateDelta)
    assert d_app.status == Status.RUNNING
    assert d_app.admission_closed is False
    assert d_app.phase == Phase.EXPLORE
    assert d_app.phase_visit_id == "visit-e1"
    assert len(d_app.updated_visits) == 2
    s_next = apply_state_delta(s_wait, d_app)
    hist = validate_phase_history(s_next)
    assert isinstance(hist, PhaseHistorySummary)


# ---------------------------------------------------------------------------
# 7. 同一 ID 重複検索（リビジョン拒否より先行）と同一 ID / 異本文拒否
# ---------------------------------------------------------------------------


def test_duplicate_command_lookup_precedes_revision_rejection_and_rejects_body_conflict() -> None:
    state = _make_running_state()
    cmd_orig = ControlCommand(
        command_id="cmd-idem-1",
        identity=state.identity,
        expected_revision=1,
        kind=ControlCommandKind.PAUSE,
    )
    d1 = reduce_command(state, cmd_orig, _valid_facts())
    assert isinstance(d1, StateDelta)
    s2 = apply_state_delta(state, d1)
    assert s2.revision == 2

    # ACK 喪失再送: expected_revision=1 は現在 revision=2 と異なるが、同一 ID・同一本文なら保存レシートを返す。
    d_replay = reduce_command(s2, cmd_orig, _valid_facts())
    assert isinstance(d_replay, StateDelta)
    assert d_replay.is_duplicate_replay is True
    assert d_replay.receipt == d1.receipt
    assert d_replay.next_revision == 2
    assert d_replay.appended_transitions == ()
    assert d_replay.updated_visits == ()

    # 同一 ID・異なる本文（kind を cancel に改変）は stale_revision ではなく command_id_conflict で拒否。
    cmd_conflict = ControlCommand(
        command_id="cmd-idem-1",
        identity=state.identity,
        expected_revision=1,
        kind=ControlCommandKind.CANCEL,
    )
    rej = reduce_command(s2, cmd_conflict, _valid_facts())
    assert isinstance(rej, Rejection) and rej.reason_code == "command_id_conflict"

    # 新しい ID で古い expected_revision=1 を送ると stale_revision。
    cmd_stale = ControlCommand(
        command_id="cmd-fresh-stale",
        identity=state.identity,
        expected_revision=1,
        kind=ControlCommandKind.PAUSE,
    )
    rej_stale = reduce_command(s2, cmd_stale, _valid_facts())
    assert isinstance(rej_stale, Rejection) and rej_stale.reason_code == "stale_revision"


# ---------------------------------------------------------------------------
# 8. A40 -> B80 -> old-A・done 適格性マトリクス・不確実/分岐ヘッド
# ---------------------------------------------------------------------------


def _build_lineage_a40_b80() -> tuple[SourceRef, SourceRef, SourceEvidenceFacts, LineageHeadFacts]:
    ref_a = SourceRef(scan_id="scan-a", run_id="exec-a", revision=10, phase_visit_id="visit-a1")
    ref_b = SourceRef(scan_id="scan-b", run_id="exec-b", revision=20, phase_visit_id="visit-b1")
    ident_a = _make_identity(scan_id="scan-a", exec_id="exec-a")

    budget_a = BudgetSnapshot(
        limits={"target_requests": 100},
        used={"target_requests": 40},
        reserved={"target_requests": 0},
        exhausted_dimensions=(),
        as_of_revision=10,
    )
    budget_b = BudgetSnapshot(
        limits={"target_requests": 100},
        used={"target_requests": 80},
        reserved={"target_requests": 0},
        exhausted_dimensions=(),
        as_of_revision=20,
    )
    artifacts_a = (
        _make_artifact("art-ctx-a", ArtifactKind.SCAN_CONTEXT, producer=ident_a),
        _make_artifact("art-surf-a", ArtifactKind.SURFACE_MODEL, producer=ident_a),
        _make_artifact("art-obs-a", ArtifactKind.PROBE_OBSERVATIONS, producer=ident_a),
    )
    ev_a = SourceEvidenceFacts(
        source=ref_a,
        lineage_id="lineage-1",
        status="partial",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=artifacts_a,
        evidence_budget=budget_a,
        evidence_completed_work_ids=frozenset({"w1"}),
        evidence_sent_or_unknown_work_ids=frozenset(),
        history_provenance=HistoryProvenance.CANONICAL,
    )
    head_b = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_b,
        latest_head_status="done",
        ancestor_chain=(ref_a, ref_b),
        head_budget=budget_b,
        head_completed_work_ids=frozenset({"w1", "w2"}),
        head_sent_or_unknown_work_ids=frozenset({"w3"}),
        head_history_provenance=HistoryProvenance.CANONICAL,
    )
    return ref_a, ref_b, ev_a, head_b


def test_a40_b80_old_a_stale_rejection_and_older_evidence_rerun_inherits_b80() -> None:
    ref_a, ref_b, ev_a, head_b = _build_lineage_a40_b80()

    # 1) A40 -> B80 後に old-A を通常 checkpoint_resume すると stale_executable_source で拒否。
    resume_old_a = validate_start_intent(
        {
            "command_id": "cmd-resume-old-a",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_a,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(resume_old_a, StartIntent)
    rej = evaluate_source_eligibility(resume_old_a, ev_a, head_b)
    assert isinstance(rej, Rejection)
    assert rej.reason_code == "stale_executable_source"
    assert rej.details["current_head"]["scan_id"] == "scan-b"
    assert rej.details["current_head"]["revision"] == 20

    # 2) 重複コマンド再送（B を作った元のコマンド ID）は stale 拒否より先に保存レシートを返す。
    saved_receipt = Receipt(
        command_id="cmd-resume-old-a",
        identity=_make_identity(scan_id="scan-b", exec_id="exec-b"),
        admitted_revision=1,
        applied_revision=1,
        state=ReceiptState.APPLIED,
        reason_code=None,
        request_fingerprint=command_fingerprint(resume_old_a),
        destination_scan_id="scan-b",
        destination_run_id="exec-b",
    )
    head_with_receipt = replace(head_b, existing_receipts={"cmd-resume-old-a": saved_receipt})
    replay = evaluate_source_eligibility(resume_old_a, ev_a, head_with_receipt)
    assert isinstance(replay, SourceEligibilityResult)
    assert replay.is_duplicate_replay is True
    assert replay.duplicate_receipt == saved_receipt

    # 3) old-A を読み取り専用証跡とする phase_rerun:
    #    予算は B80 (80/100, 残り 20) を継承し、30 コスト候補は budget_exhausted で拒否。
    validate_spec_only = {
        "schema_version": 1,
        "depth": "full",
        "start_phase": "validate",
        "end_phase": "validate",
        "boundaries": _all_auto_boundaries(),
    }
    rerun_old_a = validate_start_intent(
        {
            "command_id": "cmd-rerun-val-from-a",
            "kind": "phase_rerun",
            "execution": validate_spec_only,
            "source": ref_a,
            "rerun_phase": "validate",
            "config": {},
        }
    )
    assert isinstance(rerun_old_a, StartIntent)

    head_cost_30 = replace(head_b, candidate_estimated_cost={"target_requests": 30})
    rej_budget = evaluate_source_eligibility(rerun_old_a, ev_a, head_cost_30)
    assert isinstance(rej_budget, Rejection) and rej_budget.reason_code == "budget_exhausted"

    # B80 の未解決 unknown ("w3") は、A40 がそれより古くても自動再送を拒否する。
    head_auto_w3 = replace(
        head_b,
        candidate_estimated_cost={"target_requests": 10},
        candidate_auto_replay_work_ids=frozenset({"w3"}),
    )
    rej_unknown = evaluate_source_eligibility(rerun_old_a, ev_a, head_auto_w3)
    assert isinstance(rej_unknown, Rejection) and rej_unknown.reason_code == "unknown_action_outcome"

    # 15 コストかつ unknown 自動再送なしなら受理し、B80 の会計 (80) と完了/unknown 履歴を 1 回だけ継承。
    head_cost_15 = replace(head_b, candidate_estimated_cost={"target_requests": 15})
    ok = evaluate_source_eligibility(rerun_old_a, ev_a, head_cost_15)
    assert isinstance(ok, SourceEligibilityResult)
    assert ok.eligible is True
    assert ok.evidence_source == ref_a
    assert ok.inherited_head == ref_b
    assert ok.inherited_budget is not None
    assert ok.inherited_budget.used["target_requests"] == 80
    assert ok.completed_work_ids == frozenset({"w1", "w2"})
    assert ok.sent_or_unknown_work_ids == frozenset({"w3"})
    assert ok.unknown_blocks_auto_replay is True


def test_done_ordinary_rejection_vs_compatible_selected_rerun_and_forked_head() -> None:
    ref_b = SourceRef(scan_id="scan-b", run_id="exec-b", revision=20, phase_visit_id="visit-b1")
    ident_b = _make_identity(scan_id="scan-b", exec_id="exec-b")
    ev_done = SourceEvidenceFacts(
        source=ref_b,
        lineage_id="lineage-1",
        status="done",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=(
            _make_artifact("art-ctx-b", ArtifactKind.SCAN_CONTEXT, producer=ident_b),
            _make_artifact("art-surf-b", ArtifactKind.SURFACE_MODEL, producer=ident_b),
            _make_artifact("art-obs-b", ArtifactKind.PROBE_OBSERVATIONS, producer=ident_b),
        ),
    )
    head_b = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_b,
        latest_head_status="done",
        ancestor_chain=(ref_b,),
        head_budget=BudgetSnapshot(
            limits={"target_requests": 100},
            used={"target_requests": 50},
            reserved={"target_requests": 0},
            exhausted_dimensions=(),
            as_of_revision=20,
        ),
    )

    # 1) 通常の checkpoint_resume は最新ヘッドであっても done を拒否する。
    ordinary_resume = validate_start_intent(
        {
            "command_id": "cmd-resume-done",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_b,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(ordinary_resume, StartIntent)
    rej_done = evaluate_source_eligibility(ordinary_resume, ev_done, head_b)
    assert isinstance(rej_done, Rejection) and rej_done.reason_code == "source_done"

    # 2) 明示的 phase_rerun (Validate-only / Finalize-only) は互換 done を受理する。
    for phase_name in ("validate", "finalize"):
        rerun_intent = validate_start_intent(
            {
                "command_id": f"cmd-rerun-{phase_name}",
                "kind": "phase_rerun",
                "execution": {
                    "schema_version": 1,
                    "depth": "full",
                    "start_phase": phase_name,
                    "end_phase": phase_name,
                    "boundaries": _all_auto_boundaries(),
                },
                "source": ref_b,
                "rerun_phase": phase_name,
                "config": {},
            }
        )
        assert isinstance(rerun_intent, StartIntent)
        ok = evaluate_source_eligibility(rerun_intent, ev_done, head_b)
        assert isinstance(ok, SourceEligibilityResult) and ok.eligible is True

    # 3) 不確実・分岐ヘッドは常に lineage_head_unreconciled でフェイルクローズ。
    ref_b2 = SourceRef(scan_id="scan-b2", run_id="exec-b2", revision=20, phase_visit_id="visit-b2")
    forked_head = replace(head_b, conflicting_heads=(ref_b, ref_b2))
    unreconciled_head = replace(head_b, reconciled=False, unreconciled_reason="missing_chain_state")
    for bad_head in (forked_head, unreconciled_head):
        res = evaluate_source_eligibility(ordinary_resume, ev_done, bad_head)
        assert isinstance(res, Rejection) and res.reason_code == "lineage_head_unreconciled"


# ---------------------------------------------------------------------------
# 9. D1/E1/D2 partial/Finalize -> D3 継続、空作業、never_visited vs legacy_unknown、跨ぎ終了、原子的差分
# ---------------------------------------------------------------------------


def test_d1_e1_d2_partial_finalize_d3_continuation_and_history_invariants() -> None:
    ident1 = _make_identity(scan_id="scan-1", exec_id="exec-1")
    s = _make_running_state(identity=ident1, phase=Phase.DISCOVER, visit_id="visit-d1", revision=1)

    # D1 -> E1（原子的終了＋開始）
    d_d1_e1 = reduce_command(
        s,
        BoundaryReachedCommand(
            command_id="cmd-d1-e1",
            identity=ident1,
            expected_revision=1,
            phase_visit_id="visit-d1",
            target_phase=Phase.EXPLORE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="surface_captured",
            next_visit_id="visit-e1",
            exit_transition_id="tr-ex-d1",
            enter_transition_id="tr-en-e1",
        ),
        _valid_facts(visit_work_count=3),
    )
    assert isinstance(d_d1_e1, StateDelta)
    assert len(d_d1_e1.updated_visits) == 2
    assert d_d1_e1.updated_visits[0].exited_revision == 2
    assert d_d1_e1.updated_visits[1].entered_revision == 2
    s = apply_state_delta(s, d_d1_e1)

    # E1 -> D2（Explore から Discover への再訪）
    d_e1_d2 = reduce_command(
        s,
        BoundaryReachedCommand(
            command_id="cmd-e1-d2",
            identity=ident1,
            expected_revision=2,
            phase_visit_id="visit-e1",
            target_phase=Phase.DISCOVER,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="new_surface_found",
            next_visit_id="visit-d2",
            exit_transition_id="tr-ex-e1",
            enter_transition_id="tr-en-d2",
        ),
        _valid_facts(visit_work_count=2),
    )
    assert isinstance(d_e1_d2, StateDelta)
    s = apply_state_delta(s, d_e1_d2)

    # 空作業一覧の D2 は明示ガード理由なしに COMPLETED / SKIPPED へ閉じられない。
    rej_empty = reduce_command(
        s,
        CloseToFinalizeCommand(
            command_id="cmd-empty-completed",
            identity=ident1,
            expected_revision=3,
            phase_visit_id="visit-d2",
            exit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="no_work",
            next_visit_id="visit-f1",
            exit_transition_id="tr-ex-d2",
            enter_transition_id="tr-en-f1",
        ),
        _valid_facts(visit_work_count=0, empty_work_explicit_reason=None),
    )
    assert isinstance(rej_empty, Rejection) and rej_empty.reason_code == "invalid_transition"

    # 空作業のまま D2 を PARTIAL で閉じ、原子的に Finalize へ進む。
    d_d2_fin = reduce_command(
        s,
        CloseToFinalizeCommand(
            command_id="cmd-d2-partial-fin",
            identity=ident1,
            expected_revision=3,
            phase_visit_id="visit-d2",
            exit_outcome=PhaseVisitOutcome.PARTIAL,
            reason_code="operator_safe_stop",
            next_visit_id="visit-f1",
            exit_transition_id="tr-ex-d2",
            enter_transition_id="tr-en-f1",
            pending_work_ref_ids=("unit-pending-1",),
        ),
        _valid_facts(visit_work_count=0),
    )
    assert isinstance(d_d2_fin, StateDelta)
    s = apply_state_delta(s, d_d2_fin)

    # Finalize を PARTIAL 終端で確定（Validate の完了作業を work_refs に混ぜても訪問履歴は推測しない）。
    fake_validate_work = WorkRef(
        logical_id="val-unit-1",
        adapter="normal",
        phase_visit_id="visit-f1",
        actor=Actor.SCANNER,
        strategy_id="verify",
        dependency_refs=(),
        attempt_refs=("att-1",),
        state=WorkState.COMPLETE,
        reason_code=None,
    )
    s = replace(s, work_refs=(fake_validate_work,))
    d_done = reduce_command(
        s,
        CompleteFinalizeCommand(
            command_id="cmd-complete-fin",
            identity=ident1,
            expected_revision=4,
            phase_visit_id="visit-f1",
            exit_transition_id="tr-ex-f1",
            terminal_status=Status.PARTIAL,
            reason_code="operator_safe_stop",
        ),
        _valid_facts(local_save_succeeded=True, has_required_gaps=True),
    )
    assert isinstance(d_done, StateDelta)
    s_terminal = apply_state_delta(s, d_done)

    # 履歴検証: D1 completed が D2 partial を覆い隠さず、Validate は never_visited のまま。
    summary = validate_phase_history(s_terminal)
    assert isinstance(summary, PhaseHistorySummary)
    assert summary.phase_summaries[Phase.DISCOVER].visit_ids == ("visit-d1", "visit-d2")
    assert summary.phase_summaries[Phase.DISCOVER].latest_outcome == PhaseVisitOutcome.PARTIAL
    assert summary.phase_summaries[Phase.DISCOVER].has_incomplete_visit is True
    assert summary.phase_summaries[Phase.EXPLORE].latest_outcome == PhaseVisitOutcome.COMPLETED
    assert summary.phase_summaries[Phase.VALIDATE].status == "never_visited"
    assert summary.phase_summaries[Phase.FINALIZE].latest_outcome == PhaseVisitOutcome.COMPLETED

    # LEGACY_UNKNOWN 出所では未訪問フェーズが legacy_unknown になる（never_visited でも completed でもない）。
    legacy_state = replace(s_terminal, phase_history_provenance=HistoryProvenance.LEGACY_UNKNOWN)
    legacy_summary = validate_phase_history(legacy_state)
    assert isinstance(legacy_summary, PhaseHistorySummary)
    assert legacy_summary.phase_summaries[Phase.VALIDATE].status == "legacy_unknown"

    # 跨ぎ実行での未終了 D2 クローズと D3 新規開始（Run 1 rev=10 -> Run 2 rev=1 の修飾終了）。
    open_d2_state = replace(
        _make_running_state(identity=ident1, phase=Phase.DISCOVER, visit_id="visit-d2", revision=10),
        phase_visits=(
            s_terminal.phase_visits[0],  # visit-d1 completed
            s_terminal.phase_visits[1],  # visit-e1 completed
            PhaseVisit(
                visit_id="visit-d2",
                identity=ident1,
                phase=Phase.DISCOVER,
                entered_revision=10,
                exited_revision=None,
                entered_snapshot=SourceRef("scan-1", "exec-1", 10, "visit-d2"),
                exited_snapshot=None,
                outcome=PhaseVisitOutcome.ACTIVE,
                reason_code=None,
                boundary_decision_ref=None,
                consumed_artifact_refs=(),
                produced_artifact_refs=(),
            ),
        ),
        phase_transitions=s_terminal.phase_transitions[:5],
    )
    ident2 = _make_identity(scan_id="scan-2", exec_id="exec-2")
    reconciled = reconcile_continuation_visits(
        open_d2_state.phase_visits,
        open_d2_state.phase_transitions,
        successor_identity=ident2,
        successor_revision=1,
        next_phase=Phase.DISCOVER,
        next_visit_id="visit-d3",
        resumed_transition_id="tr-res-2",
        enter_transition_id="tr-en-d3",
        closure_outcome=PhaseVisitOutcome.PARTIAL,
        closure_reason_code="interrupted_before_continuation",
        closure_transition_id="tr-close-d2-in-run2",
    )
    assert not isinstance(reconciled, Rejection)
    cont_visits, cont_transitions = reconciled

    ref_run1 = SourceRef("scan-1", "exec-1", 10, "visit-d2")
    ref_run2 = SourceRef("scan-2", "exec-2", 1, "visit-d3")
    cont_state = ExecutionState(
        schema_version=EXECUTION_SCHEMA_VERSION,
        identity=ident2,
        revision=1,
        plan_revision=1,
        spec=s_terminal.spec,
        source=ref_run1,
        inherited_head=ref_run1,
        previous_commit=ref_run1,
        phase=Phase.DISCOVER,
        phase_visit_id="visit-d3",
        phase_visits=cont_visits,
        phase_transitions=cont_transitions,
        phase_history_provenance=HistoryProvenance.CANONICAL,
        status=Status.RUNNING,
        reason_code=None,
        resume_cursor=None,
        admission_closed=False,
        control_intent=None,
        boundary_plan_update=None,
        pending_confirmation=None,
        work_refs=(),
        artifact_refs=(),
        budget_ref="budget-ledger-1",
        coverage=None,
        receipts={},
    )
    cont_summary = validate_phase_history(cont_state, predecessor_chain=(ref_run1, ref_run2))
    assert isinstance(cont_summary, PhaseHistorySummary)
    assert cont_summary.phase_summaries[Phase.DISCOVER].visit_ids == ("visit-d1", "visit-d2", "visit-d3")
    assert cont_summary.visits_by_phase[Phase.DISCOVER][1].exited_revision == 1
    assert cont_summary.visits_by_phase[Phase.DISCOVER][1].entered_revision == 10
    assert cont_summary.open_visit_id == "visit-d3"

    # 前任連鎖が逆転している跨ぎ終了は拒否される。
    bad_chain = validate_phase_history(cont_state, predecessor_chain=(ref_run2, ref_run1))
    assert isinstance(bad_chain, Rejection) and bad_chain.reason_code == "invalid_phase_history"

    # 同一実行内で exited_revision < entered_revision は拒否される。
    bad_same_run_visit = PhaseVisit(
        visit_id="visit-bad",
        identity=ident1,
        phase=Phase.DISCOVER,
        entered_revision=5,
        exited_revision=3,
        entered_snapshot=SourceRef("scan-1", "exec-1", 5, "visit-bad"),
        exited_snapshot=SourceRef("scan-1", "exec-1", 3, "visit-bad"),
        outcome=PhaseVisitOutcome.COMPLETED,
        reason_code="impossible",
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    bad_same_run_state = replace(
        s_terminal,
        phase_visits=(bad_same_run_visit,),
        phase_transitions=(),
    )
    rej_order = validate_phase_history(bad_same_run_state)
    assert isinstance(rej_order, Rejection) and rej_order.reason_code == "invalid_phase_history"


def test_coverage_no_double_counting_and_zero_denominator_is_null() -> None:
    """再訪・複数 attempt は二重計上せず、分母 0 は None（100% でない）になる。"""
    w1_first = WorkRef(
        logical_id="obl-1",
        adapter="normal",
        phase_visit_id="visit-e1",
        actor=Actor.SCANNER,
        strategy_id="xss",
        dependency_refs=(),
        attempt_refs=("att-1",),
        state=WorkState.PARTIAL,
        reason_code=None,
    )
    w1_retry = WorkRef(
        logical_id="obl-1",
        adapter="normal",
        phase_visit_id="visit-e2",
        actor=Actor.SCANNER,
        strategy_id="xss",
        dependency_refs=(),
        attempt_refs=("att-1", "att-2"),
        state=WorkState.COMPLETE,
        reason_code=None,
    )
    w2 = WorkRef(
        logical_id="obl-2",
        adapter="normal",
        phase_visit_id="visit-e2",
        actor=Actor.SCANNER,
        strategy_id="sqli",
        dependency_refs=(),
        attempt_refs=(),
        state=WorkState.PLANNED,
        reason_code=None,
    )
    cov = compute_coverage_view(
        plan_revision=2,
        as_of_revision=5,
        requested_depth=Depth.FULL,
        work_refs=(w1_first, w1_retry, w2),
        frontier=FrontierState.OPEN,
    )
    assert not isinstance(cov, Rejection)
    assert cov.known_required_count == 2
    assert cov.required_counts.complete == 1
    assert cov.required_counts.unexecuted == 1
    assert cov.known_plan_fraction == pytest.approx(0.5)
    assert cov.full_fulfillment == CoverageFulfillment.PARTIAL

    # 分母 0 は None（100% にしない）
    empty_cov = compute_coverage_view(
        plan_revision=1,
        as_of_revision=1,
        requested_depth=Depth.FULL,
        work_refs=(),
        frontier=FrontierState.UNKNOWN,
    )
    assert not isinstance(empty_cov, Rejection)
    assert empty_cov.known_required_count == 0
    assert empty_cov.known_plan_fraction is None
    assert empty_cov.full_fulfillment == CoverageFulfillment.UNKNOWN

    # Quick が承認サブセットを完了しても full_fulfillment は SATISFIED にしない。
    quick_cov = compute_coverage_view(
        plan_revision=1,
        as_of_revision=2,
        requested_depth=Depth.QUICK,
        work_refs=(w1_retry,),
        frontier=FrontierState.CLOSED,
    )
    assert not isinstance(quick_cov, Rejection)
    assert quick_cov.fulfillment == CoverageFulfillment.SATISFIED
    assert quick_cov.full_fulfillment == CoverageFulfillment.PARTIAL


def test_operation_classification_and_adaptive_depth_action_gate() -> None:
    assert classify_operation(Mode.NORMAL, "login_form_capture", "surface_discovery") == Phase.DISCOVER
    assert classify_operation(Mode.NORMAL, "login_form_probe", "active_probe") == Phase.EXPLORE
    assert classify_operation(Mode.AGENT, "waf_observe", "observation") == Phase.DISCOVER
    assert classify_operation(Mode.AGENT, "waf_probe", "active_probe") == Phase.EXPLORE
    assert isinstance(classify_operation(Mode.AGENT, "checkpointing", "persistence"), Rejection)

    adaptive_spec = validate_spec(
        {
            "schema_version": 1,
            "depth": "adaptive",
            "start_phase": "prepare",
            "end_phase": "finalize",
            "boundaries": _all_auto_boundaries(),
        },
        SpecCapabilities(
            depth_bounds=DepthBounds(target_requests=20, active_seconds=60.0, work_steps=10, concurrency=1)
        ),
    )
    assert isinstance(adaptive_spec, ExecutionSpec)
    state = _make_running_state(spec=adaptive_spec, phase=Phase.EXPLORE, visit_id="visit-e1")
    work = WorkRef(
        logical_id="u-1",
        adapter="normal",
        phase_visit_id="visit-e1",
        actor=Actor.SCANNER,
        strategy_id="passive_check",
        dependency_refs=(),
        attempt_refs=(),
        state=WorkState.PLANNED,
        reason_code=None,
    )
    assert evaluate_action(state, work, _valid_facts()).allowed is True
    # unknown 副作用・LLM 動的ペイロード生成はいずれも拒否
    assert evaluate_action(
        state, work, _valid_facts(side_effect_class=SideEffectClass.UNKNOWN)
    ).allowed is False
    assert evaluate_action(
        state, work, _valid_facts(requires_llm_generated_payload=True)
    ).allowed is False


# ---------------------------------------------------------------------------
# 10. 集中的な負のミューテーション対照テスト（5 つの必須違反を検出できることを証明）
# ---------------------------------------------------------------------------


def _assert_stale_source_rejected(evaluator) -> None:
    ref_a, _ref_b, ev_a, head_b = _build_lineage_a40_b80()
    intent = validate_start_intent(
        {
            "command_id": "cmd-mut-stale",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_a,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(intent, StartIntent)
    result = evaluator(intent, ev_a, head_b)
    assert isinstance(result, Rejection), "stale executable source must be rejected"
    assert result.reason_code == "stale_executable_source"


def _assert_done_not_universally_allowed(evaluator) -> None:
    ref_b = SourceRef(scan_id="scan-b", run_id="exec-b", revision=20, phase_visit_id="visit-b1")
    ident_b = _make_identity(scan_id="scan-b", exec_id="exec-b")
    ev_done = SourceEvidenceFacts(
        source=ref_b,
        lineage_id="lineage-1",
        status="done",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=(_make_artifact("art-ctx-b", ArtifactKind.SCAN_CONTEXT, producer=ident_b),),
    )
    head_b = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_b,
        latest_head_status="done",
        ancestor_chain=(ref_b,),
    )
    intent = validate_start_intent(
        {
            "command_id": "cmd-mut-done",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_b,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(intent, StartIntent)
    result = evaluator(intent, ev_done, head_b)
    assert isinstance(result, Rejection), "done source must be rejected for ordinary checkpoint_resume"
    assert result.reason_code == "source_done"


def _assert_partial_revisit_not_treated_completed(validator) -> None:
    ident = _make_identity()
    d1 = PhaseVisit(
        visit_id="visit-d1",
        identity=ident,
        phase=Phase.DISCOVER,
        entered_revision=1,
        exited_revision=2,
        entered_snapshot=SourceRef("scan-a", "exec-a", 1, "visit-d1"),
        exited_snapshot=SourceRef("scan-a", "exec-a", 2, "visit-d1"),
        outcome=PhaseVisitOutcome.COMPLETED,
        reason_code="d1_ok",
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    d2 = PhaseVisit(
        visit_id="visit-d2",
        identity=ident,
        phase=Phase.DISCOVER,
        entered_revision=3,
        exited_revision=4,
        entered_snapshot=SourceRef("scan-a", "exec-a", 3, "visit-d2"),
        exited_snapshot=SourceRef("scan-a", "exec-a", 4, "visit-d2"),
        outcome=PhaseVisitOutcome.PARTIAL,
        reason_code="d2_interrupted",
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    st = replace(
        _make_running_state(identity=ident, phase=Phase.DISCOVER, visit_id="visit-d2", revision=4),
        status=Status.PARTIAL,
        phase_visits=(d1, d2),
        phase_transitions=(),
    )
    summary = validator(st)
    assert isinstance(summary, PhaseHistorySummary)
    assert summary.phase_summaries[Phase.DISCOVER].latest_outcome == PhaseVisitOutcome.PARTIAL
    assert summary.phase_summaries[Phase.DISCOVER].status == "partial"


def _assert_pending_timeout_not_approved(reducer) -> None:
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    pending = ConfirmationRecord(
        confirmation_id="conf-1",
        identity=state.identity,
        phase_visit_id="visit-d1",
        from_phase=Phase.DISCOVER,
        to_phase=Phase.EXPLORE,
        plan_revision=1,
        policy_revision="policy-1",
        auth_context_id="auth-1",
        scope_revision="scope-1",
        permitted_work_refs=(),
        budget_revision="budget-1",
        created_at_utc=1000.0,
        expires_at_utc=1600.0,
        monotonic_deadline=700.0,
        decision=ConfirmationDecision.PENDING,
    )
    waiting_visit = replace(state.phase_visits[0], outcome=PhaseVisitOutcome.WAITING)
    s_wait = replace(
        state,
        status=Status.WAITING_FOR_HUMAN,
        admission_closed=True,
        pending_confirmation=pending,
        phase_visits=(waiting_visit,),
    )
    res = reducer(
        s_wait,
        ControlCommand(
            command_id="cmd-mut-timeout",
            identity=s_wait.identity,
            expected_revision=1,
            kind=ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id="visit-d1",
            confirmation_id="conf-1",
        ),
        _valid_facts(now_utc=1600.0, now_monotonic=700.0),
    )
    assert isinstance(res, Rejection), "expired pending confirmation must never be approved"
    assert res.reason_code == "approval_expired"


def _assert_finish_plan_not_immediate_stop(reducer) -> None:
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    res = reducer(
        state,
        BoundaryPlanUpdate(
            command_id="cmd-mut-finish-plan",
            identity=state.identity,
            expected_revision=1,
            phase_visit_id="visit-d1",
            kind=BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
            boundary_action=BoundaryAction.STOP,
            expected_plan_revision=1,
        ),
        _valid_facts(),
    )
    assert isinstance(res, StateDelta)
    assert res.admission_closed is False, "BoundaryPlanUpdate must not immediately close admission"
    assert res.status == Status.RUNNING, "BoundaryPlanUpdate must not set stopping"
    assert res.control_intent is None, "BoundaryPlanUpdate must not become a control_intent"


def test_negative_mutation_controls_catch_all_five_forbidden_regressions() -> None:
    """5 種の禁止ミューテーションはいずれも契約アサーションを確実に失敗させる。"""
    # まず実装本体がすべての契約アサーションを通過することを確認。
    _assert_stale_source_rejected(evaluate_source_eligibility)
    _assert_done_not_universally_allowed(evaluate_source_eligibility)
    _assert_partial_revisit_not_treated_completed(validate_phase_history)
    _assert_pending_timeout_not_approved(reduce_command)
    _assert_finish_plan_not_immediate_stop(reduce_command)

    # 1) ミューテーション: 古いソース (old-A) を受理してしまう欠陥
    def mut_accept_stale(intent, ev, head):
        return SourceEligibilityResult(
            eligible=True,
            intent_kind=intent.kind,
            evidence_source=ev.source,
            inherited_head=ev.source,
            previous_commit=ev.source,
            inherited_budget=ev.evidence_budget,
            completed_work_ids=ev.evidence_completed_work_ids,
            sent_or_unknown_work_ids=frozenset(),
            unknown_blocks_auto_replay=False,
            reused_artifact_refs=ev.artifact_refs,
            requires_human_auth_revalidation=False,
            initial_status=Status.QUEUED,
            inherited_history_provenance=HistoryProvenance.CANONICAL,
        )

    with pytest.raises(AssertionError):
        _assert_stale_source_rejected(mut_accept_stale)

    # 2) ミューテーション: done ソースを通常 resume でも無条件許可してしまう欠陥
    with pytest.raises(AssertionError):
        _assert_done_not_universally_allowed(mut_accept_stale)

    # 3) ミューテーション: D1 completed が D2 partial を覆い隠して completed 扱いする欠陥
    def mut_mask_partial_revisit(state):
        real = validate_phase_history(state)
        assert isinstance(real, PhaseHistorySummary)
        fake_summaries = dict(real.phase_summaries)
        fake_summaries[Phase.DISCOVER] = replace(
            fake_summaries[Phase.DISCOVER],
            status="completed",
            latest_outcome=PhaseVisitOutcome.COMPLETED,
            has_incomplete_visit=False,
        )
        return replace(real, phase_summaries=fake_summaries)

    with pytest.raises(AssertionError):
        _assert_partial_revisit_not_treated_completed(mut_mask_partial_revisit)

    # 4) ミューテーション: 期限切れ確認をタイムアウト承認してしまう欠陥
    def mut_timeout_approves(state, command, facts):
        return StateDelta(
            expected_revision=state.revision,
            next_revision=state.revision + 1,
            next_plan_revision=state.plan_revision,
            status=Status.RUNNING,
            reason_code=None,
            phase=Phase.EXPLORE,
            phase_visit_id="visit-e1",
            admission_closed=False,
            control_intent=None,
            boundary_plan_update=None,
            pending_confirmation=None,
            resume_cursor=None,
            updated_visits=(),
            appended_transitions=(),
            receipt=Receipt(
                command_id=command.command_id,
                identity=state.identity,
                admitted_revision=state.revision + 1,
                applied_revision=state.revision + 1,
                state=ReceiptState.APPLIED,
                reason_code=None,
            ),
        )

    with pytest.raises(AssertionError):
        _assert_pending_timeout_not_approved(mut_timeout_approves)

    # 5) ミューテーション: BoundaryPlanUpdate を即時停止 (admission_closed/STOPPING/control_intent) 扱いする欠陥
    def mut_finish_plan_immediate_stop(state, command, facts):
        real = reduce_command(state, command, facts)
        assert isinstance(real, StateDelta)
        return replace(
            real,
            admission_closed=True,
            status=Status.STOPPING,
            control_intent=ControlIntent(
                kind=ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
                requested_revision=real.next_revision,
                boundary="safe_boundary",
                command_id=command.command_id,
            ),
        )

    with pytest.raises(AssertionError):
        _assert_finish_plan_not_immediate_stop(mut_finish_plan_immediate_stop)


# ---------------------------------------------------------------------------
# 11. 追加の境界条件・エッジケース反証テスト
# ---------------------------------------------------------------------------


def test_start_intent_cross_field_rules_and_quick_intent_eligibility() -> None:
    ref_a = SourceRef("scan-a", "exec-a", 5, "visit-a1")

    # start は source / rerun_phase を許可しない
    assert isinstance(
        validate_start_intent(
            {
                "command_id": "cmd-s1",
                "kind": "start",
                "execution": None,
                "source": ref_a,
                "rerun_phase": None,
                "config": {},
            }
        ),
        Rejection,
    )
    assert isinstance(
        validate_start_intent(
            {
                "command_id": "cmd-s2",
                "kind": "start",
                "execution": None,
                "source": None,
                "rerun_phase": "validate",
                "config": {},
            }
        ),
        Rejection,
    )

    # checkpoint_resume は source 必須・rerun_phase 禁止
    assert isinstance(
        validate_start_intent(
            {
                "command_id": "cmd-r1",
                "kind": "checkpoint_resume",
                "execution": None,
                "source": None,
                "rerun_phase": None,
                "config": {},
            }
        ),
        Rejection,
    )
    assert isinstance(
        validate_start_intent(
            {
                "command_id": "cmd-r2",
                "kind": "checkpoint_resume",
                "execution": None,
                "source": ref_a,
                "rerun_phase": "explore",
                "config": {},
            }
        ),
        Rejection,
    )

    # phase_rerun は start_phase == end_phase == rerun_phase 必須
    assert isinstance(
        validate_start_intent(
            {
                "command_id": "cmd-pr1",
                "kind": "phase_rerun",
                "execution": {
                    "schema_version": 1,
                    "depth": "full",
                    "start_phase": "discover",
                    "end_phase": "validate",
                    "boundaries": _all_auto_boundaries(),
                },
                "source": ref_a,
                "rerun_phase": "validate",
                "config": {},
            }
        ),
        Rejection,
    )

    # 事前に有限上限付きで検証済みの Quick StartIntent が evaluate_source_eligibility を通過する
    quick_caps = SpecCapabilities(
        depth_bounds=DepthBounds(target_requests=25, active_seconds=60.0, work_steps=10, concurrency=2)
    )
    quick_intent = validate_start_intent(
        {
            "command_id": "cmd-quick-resume",
            "kind": "checkpoint_resume",
            "execution": {
                "schema_version": 1,
                "depth": "quick",
                "start_phase": "discover",
                "end_phase": "finalize",
                "boundaries": _all_auto_boundaries(),
            },
            "source": ref_a,
            "rerun_phase": None,
            "config": {},
        },
        quick_caps,
    )
    assert isinstance(quick_intent, StartIntent)

    ident_a = _make_identity(scan_id="scan-a", exec_id="exec-a")
    ev_a = SourceEvidenceFacts(
        source=ref_a,
        lineage_id="lineage-1",
        status="partial",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=(_make_artifact("art-ctx-1", ArtifactKind.SCAN_CONTEXT, producer=ident_a),),
    )
    head_a = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_a,
        latest_head_status="partial",
        ancestor_chain=(ref_a,),
    )
    eligible = evaluate_source_eligibility(quick_intent, ev_a, head_a)
    assert isinstance(eligible, SourceEligibilityResult) and eligible.eligible is True


def test_source_eligibility_rejects_missing_stale_artifacts_auth_and_relabel_start() -> None:
    ref_a, ref_b, ev_a, head_b = _build_lineage_a40_b80()
    ident_b = _make_identity(scan_id="scan-b", exec_id="exec-b")

    # 既存系譜ヘッドを start として再ラベルできない
    start_intent = validate_start_intent(
        {
            "command_id": "cmd-relabel",
            "kind": "start",
            "execution": None,
            "source": None,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(start_intent, StartIntent)
    rej_relabel = evaluate_source_eligibility(start_intent, None, head_b)
    assert isinstance(rej_relabel, Rejection) and rej_relabel.reason_code == "invalid_start_intent"

    # Validate 再実行で probe_observations が STALE なら artifact_stale で拒否
    rerun_val = validate_start_intent(
        {
            "command_id": "cmd-val-stale",
            "kind": "phase_rerun",
            "execution": {
                "schema_version": 1,
                "depth": "full",
                "start_phase": "validate",
                "end_phase": "validate",
                "boundaries": _all_auto_boundaries(),
            },
            "source": ref_b,
            "rerun_phase": "validate",
            "config": {},
        }
    )
    assert isinstance(rerun_val, StartIntent)

    ev_stale_art = SourceEvidenceFacts(
        source=ref_b,
        lineage_id="lineage-1",
        status="done",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=(
            _make_artifact("art-ctx-b", ArtifactKind.SCAN_CONTEXT, producer=ident_b),
            _make_artifact("art-surf-b", ArtifactKind.SURFACE_MODEL, producer=ident_b),
            _make_artifact(
                "art-obs-b",
                ArtifactKind.PROBE_OBSERVATIONS,
                producer=ident_b,
                validity=ArtifactValidity.STALE,
            ),
        ),
    )
    rej_art = evaluate_source_eligibility(rerun_val, ev_stale_art, head_b)
    assert isinstance(rej_art, Rejection) and rej_art.reason_code == "artifact_stale"

    # 認証失効は黙って無認証再開せず、拒否または waiting_for_human を返す
    ev_auth_missing = replace(
        ev_stale_art,
        artifact_refs=(
            _make_artifact("art-ctx-b", ArtifactKind.SCAN_CONTEXT, producer=ident_b),
            _make_artifact("art-surf-b", ArtifactKind.SURFACE_MODEL, producer=ident_b),
            _make_artifact("art-obs-b", ArtifactKind.PROBE_OBSERVATIONS, producer=ident_b),
        ),
        auth_required=True,
        auth_valid=False,
        allow_waiting_for_auth_revalidation=False,
    )
    rej_auth = evaluate_source_eligibility(rerun_val, ev_auth_missing, head_b)
    assert isinstance(rej_auth, Rejection) and rej_auth.reason_code == "auth_revalidation_required"

    ev_auth_wait = replace(ev_auth_missing, allow_waiting_for_auth_revalidation=True)
    wait_auth = evaluate_source_eligibility(rerun_val, ev_auth_wait, head_b)
    assert isinstance(wait_auth, SourceEligibilityResult)
    assert wait_auth.initial_status == Status.WAITING_FOR_HUMAN
    assert wait_auth.requires_human_auth_revalidation is True
    assert wait_auth.reason_code == "auth_revalidation_required"

    # 過去証跡の legacy_unknown 出所は最新ヘッドが canonical でも継承保持する
    ev_legacy = replace(ev_a, history_provenance=HistoryProvenance.LEGACY_UNKNOWN)
    rerun_from_legacy = validate_start_intent(
        {
            "command_id": "cmd-rerun-legacy-prov",
            "kind": "phase_rerun",
            "execution": {
                "schema_version": 1,
                "depth": "full",
                "start_phase": "validate",
                "end_phase": "validate",
                "boundaries": _all_auto_boundaries(),
            },
            "source": ref_a,
            "rerun_phase": "validate",
            "config": {},
        }
    )
    assert isinstance(rerun_from_legacy, StartIntent)
    ok_legacy = evaluate_source_eligibility(rerun_from_legacy, ev_legacy, head_b)
    assert isinstance(ok_legacy, SourceEligibilityResult)
    assert ok_legacy.inherited_history_provenance == HistoryProvenance.LEGACY_UNKNOWN


def test_live_resume_cancel_supersede_plan_replay_and_finalize_save_failure() -> None:
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")

    # 1) BoundaryPlanUpdate の重複検索は expected_plan_revision 拒否より先行し、異本文は拒否
    upd = BoundaryPlanUpdate(
        command_id="cmd-bpu-1",
        identity=state.identity,
        expected_revision=1,
        phase_visit_id="visit-d1",
        kind=BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
        boundary_action=BoundaryAction.STOP,
        expected_plan_revision=1,
    )
    d1 = reduce_command(state, upd, _valid_facts())
    assert isinstance(d1, StateDelta)
    s2 = apply_state_delta(state, d1)
    assert s2.plan_revision == 2 and s2.revision == 2

    d1_replay = reduce_command(s2, upd, _valid_facts())
    assert isinstance(d1_replay, StateDelta) and d1_replay.is_duplicate_replay is True

    upd_conflict = replace(upd, boundary_action=BoundaryAction.CONFIRM)
    rej_conflict = reduce_command(s2, upd_conflict, _valid_facts())
    assert isinstance(rej_conflict, Rejection) and rej_conflict.reason_code == "command_id_conflict"

    # 2) PAUSE -> RESUME（同一訪問維持・送信フェンス解除）
    d_pause = reduce_command(
        s2,
        ControlCommand(
            command_id="cmd-p1",
            identity=s2.identity,
            expected_revision=2,
            kind=ControlCommandKind.PAUSE,
        ),
        _valid_facts(in_flight_actions=0),
    )
    assert isinstance(d_pause, StateDelta)
    s_paused = apply_state_delta(s2, d_pause)

    # セッション失効中は RESUME 拒否
    rej_res_auth = reduce_command(
        s_paused,
        ControlCommand(
            command_id="cmd-res-fail",
            identity=s_paused.identity,
            expected_revision=3,
            kind=ControlCommandKind.RESUME,
        ),
        _valid_facts(session_valid=False),
    )
    assert isinstance(rej_res_auth, Rejection) and rej_res_auth.reason_code == "auth_revalidation_required"

    # 再検証通過で RESUME 成功（元の visit-d1 を維持）
    d_res = reduce_command(
        s_paused,
        ControlCommand(
            command_id="cmd-res-ok",
            identity=s_paused.identity,
            expected_revision=3,
            kind=ControlCommandKind.RESUME,
        ),
        _valid_facts(transition_id="tr-res-live"),
    )
    assert isinstance(d_res, StateDelta)
    assert d_res.status == Status.RUNNING
    assert d_res.admission_closed is False
    assert d_res.phase_visit_id == "visit-d1"

    # 3) CANCEL は保留中確認を SUPERSEDED にし、承認として扱わない
    s_resumed = apply_state_delta(s_paused, d_res)
    confirm_spec = validate_spec(
        {
            "schema_version": 1,
            "depth": "full",
            "start_phase": "prepare",
            "end_phase": "finalize",
            "boundaries": [
                {"after": "prepare", "action": "auto"},
                {"after": "discover", "action": "confirm"},
                {"after": "explore", "action": "auto"},
                {"after": "validate", "action": "auto"},
            ],
        },
        SpecCapabilities(),
    )
    assert isinstance(confirm_spec, ExecutionSpec)
    s_conf = replace(s_resumed, spec=confirm_spec)
    d_wait = reduce_command(
        s_conf,
        BoundaryReachedCommand(
            command_id="cmd-wait-cancel",
            identity=s_conf.identity,
            expected_revision=4,
            phase_visit_id="visit-d1",
            target_phase=Phase.EXPLORE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            confirmation_id="conf-cancel-1",
            waiting_transition_id="tr-wait-c1",
        ),
        _valid_facts(),
    )
    assert isinstance(d_wait, StateDelta)
    s_waiting = apply_state_delta(s_conf, d_wait)

    d_cancel = reduce_command(
        s_waiting,
        ControlCommand(
            command_id="cmd-cancel-1",
            identity=s_waiting.identity,
            expected_revision=5,
            kind=ControlCommandKind.CANCEL,
        ),
        _valid_facts(transition_id="tr-sup-1"),
    )
    assert isinstance(d_cancel, StateDelta)
    assert d_cancel.admission_closed is True
    assert d_cancel.pending_confirmation is not None
    assert d_cancel.pending_confirmation.decision == ConfirmationDecision.SUPERSEDED

    # 4) Finalize のローカル保存失敗時は COMPLETED を拒否し、FAILED のみ許可
    s_fin = _make_running_state(phase=Phase.FINALIZE, visit_id="visit-f1")
    rej_save = reduce_command(
        s_fin,
        CompleteFinalizeCommand(
            command_id="cmd-fin-fail-save",
            identity=s_fin.identity,
            expected_revision=1,
            phase_visit_id="visit-f1",
            exit_transition_id="tr-ex-f1",
            terminal_status=Status.COMPLETED,
            reason_code="done",
        ),
        _valid_facts(local_save_succeeded=False, full_coverage_satisfied=True),
    )
    assert isinstance(rej_save, Rejection) and rej_save.reason_code == "snapshot_write_failed"

    ok_failed = reduce_command(
        s_fin,
        CompleteFinalizeCommand(
            command_id="cmd-fin-record-fail",
            identity=s_fin.identity,
            expected_revision=1,
            phase_visit_id="visit-f1",
            exit_transition_id="tr-ex-f1",
            terminal_status=Status.FAILED,
            reason_code="snapshot_write_failed",
        ),
        _valid_facts(local_save_succeeded=False),
    )
    assert isinstance(ok_failed, StateDelta) and ok_failed.status == Status.FAILED


def test_validate_phase_history_rejects_structural_violations() -> None:
    s = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    ident = s.identity

    # 同時に 2 つのオープン訪問は拒否
    v2 = PhaseVisit(
        visit_id="visit-e1",
        identity=ident,
        phase=Phase.EXPLORE,
        entered_revision=2,
        exited_revision=None,
        entered_snapshot=SourceRef("scan-a", "exec-a", 2, "visit-e1"),
        exited_snapshot=None,
        outcome=PhaseVisitOutcome.ACTIVE,
        reason_code=None,
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    assert isinstance(validate_phase_history(replace(s, phase_visits=(s.phase_visits[0], v2))), Rejection)

    # 重複 visit_id は拒否
    assert isinstance(
        validate_phase_history(replace(s, phase_visits=(s.phase_visits[0], s.phase_visits[0]))),
        Rejection,
    )

    # オープン訪問に exited_revision が付いていると拒否
    bad_open = replace(s.phase_visits[0], exited_revision=1)
    assert isinstance(validate_phase_history(replace(s, phase_visits=(bad_open,))), Rejection)

    # 終端状態にオープン訪問が残っていると拒否
    assert isinstance(validate_phase_history(replace(s, status=Status.COMPLETED)), Rejection)

    # 存在しない visit を参照する遷移は拒否
    dangling_trans = Transition(
        transition_id="tr-dangling",
        identity=ident,
        committed_revision=1,
        from_visit_id="visit-missing",
        to_visit_id="visit-d1",
        outcome=TransitionOutcome.RESUMED,
        reason_code="bad",
        boundary_decision_ref=None,
        artifact_refs=(),
    )
    assert isinstance(
        validate_phase_history(replace(s, phase_transitions=s.phase_transitions + (dangling_trans,))),
        Rejection,
    )

    # 同一訪問への重複 ENTERED 遷移は拒否
    dup_enter = Transition(
        transition_id="tr-enter-dup",
        identity=ident,
        committed_revision=2,
        from_visit_id=None,
        to_visit_id="visit-d1",
        outcome=TransitionOutcome.ENTERED,
        reason_code="reopen_attempt",
        boundary_decision_ref=None,
        artifact_refs=(),
    )
    assert isinstance(
        validate_phase_history(replace(s, phase_transitions=s.phase_transitions + (dup_enter,))),
        Rejection,
    )


# ---------------------------------------------------------------------------
# 12. 型付きネストシーケンス境界の不変性・混在 list/tuple・不正入力・負のミューテーション回帰
# ---------------------------------------------------------------------------


def _assert_typed_sequence_boundary_immutable(reducer) -> None:
    """型付きコマンドのリスト入力が確定済みデルタへ漏洩せず、list/tuple 混在で TypeError を出さないことを検証する。"""
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    ident = state.identity
    art = _make_artifact("art-post-mut", ArtifactKind.SURFACE_MODEL, producer=ident, phase_visit_id="visit-d1")

    # (a) 呼び出し元リストを reduce 後に改変しても確定済み PhaseVisit / Transition は変化しない
    consumed_list: list[ArtifactRef] = []
    produced_list: list[ArtifactRef] = []
    cmd_lists = BoundaryReachedCommand(
        command_id="cmd-seq-mut",
        identity=ident,
        expected_revision=1,
        phase_visit_id="visit-d1",
        target_phase=Phase.EXPLORE,
        visit_outcome=PhaseVisitOutcome.COMPLETED,
        reason_code="discover_done",
        consumed_artifact_refs=consumed_list,  # type: ignore[arg-type]
        produced_artifact_refs=produced_list,  # type: ignore[arg-type]
        next_visit_id="visit-e1",
        exit_transition_id="tr-ex-seq",
        enter_transition_id="tr-en-seq",
    )
    delta = reducer(state, cmd_lists, _valid_facts())
    assert isinstance(delta, StateDelta)
    assert isinstance(delta.updated_visits[0].consumed_artifact_refs, tuple)
    assert isinstance(delta.updated_visits[0].produced_artifact_refs, tuple)
    assert isinstance(delta.updated_visits[1].consumed_artifact_refs, tuple)
    assert all(isinstance(tr.artifact_refs, tuple) for tr in delta.appended_transitions)

    consumed_list.append(art)
    produced_list.append(art)
    assert delta.updated_visits[0].consumed_artifact_refs == ()
    assert delta.updated_visits[0].produced_artifact_refs == ()
    assert delta.updated_visits[1].consumed_artifact_refs == ()
    assert all(tr.artifact_refs == () for tr in delta.appended_transitions)

    # (b) list と tuple の混在でも TypeError を送出せず不変 tuple を返す
    cmd_mixed = BoundaryReachedCommand(
        command_id="cmd-seq-mixed",
        identity=ident,
        expected_revision=1,
        phase_visit_id="visit-d1",
        target_phase=Phase.EXPLORE,
        visit_outcome=PhaseVisitOutcome.COMPLETED,
        reason_code="discover_done",
        consumed_artifact_refs=[],  # type: ignore[arg-type]
        produced_artifact_refs=(),
        next_visit_id="visit-e1",
        exit_transition_id="tr-ex-mix",
        enter_transition_id="tr-en-mix",
    )
    delta_mixed = reducer(state, cmd_mixed, _valid_facts())
    assert isinstance(delta_mixed, StateDelta)
    assert isinstance(delta_mixed.updated_visits[0].consumed_artifact_refs, tuple)
    assert isinstance(delta_mixed.updated_visits[0].produced_artifact_refs, tuple)


def test_post_reduction_caller_mutation_and_mixed_list_tuple_across_all_boundaries() -> None:
    """すべての型付きコマンド・事実・履歴・継続境界で list/set が不変化され呼び出し元改変から隔離される。"""
    _assert_typed_sequence_boundary_immutable(reduce_command)

    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    ident = state.identity
    art = _make_artifact("art-1", ArtifactKind.SURFACE_MODEL, producer=ident, phase_visit_id="visit-d1")

    # CloseToFinalizeCommand: 混在 list/tuple と pending_work_ref_ids の隔離
    close_consumed: list[ArtifactRef] = [art]
    close_pending: list[str] = ["unit-1"]
    d_close = reduce_command(
        state,
        CloseToFinalizeCommand(
            command_id="cmd-close-seq",
            identity=ident,
            expected_revision=1,
            phase_visit_id="visit-d1",
            exit_outcome=PhaseVisitOutcome.PARTIAL,
            reason_code="safe_stop",
            next_visit_id="visit-f1",
            exit_transition_id="tr-ex-c1",
            enter_transition_id="tr-en-c1",
            consumed_artifact_refs=close_consumed,  # type: ignore[arg-type]
            produced_artifact_refs=(),
            pending_work_ref_ids=close_pending,  # type: ignore[arg-type]
        ),
        _valid_facts(),
    )
    assert isinstance(d_close, StateDelta)
    close_consumed.clear()
    close_pending.append("unit-mutated")
    assert d_close.updated_visits[0].consumed_artifact_refs == (art,)
    assert d_close.resume_cursor is not None
    assert d_close.resume_cursor.pending_work_ref_ids == ("unit-1",)

    # CompleteFinalizeCommand: produced_artifact_refs の隔離
    s_fin = apply_state_delta(state, d_close)
    fin_produced: list[ArtifactRef] = [art]
    d_fin = reduce_command(
        s_fin,
        CompleteFinalizeCommand(
            command_id="cmd-fin-seq",
            identity=ident,
            expected_revision=2,
            phase_visit_id="visit-f1",
            exit_transition_id="tr-ex-fseq",
            terminal_status=Status.PARTIAL,
            reason_code="safe_stop",
            produced_artifact_refs=fin_produced,  # type: ignore[arg-type]
        ),
        _valid_facts(),
    )
    assert isinstance(d_fin, StateDelta)
    fin_produced.clear()
    assert d_fin.updated_visits[0].produced_artifact_refs == (art,)
    assert d_fin.appended_transitions[0].artifact_refs == (art,)

    # GuardFacts.permitted_work_refs の確認レコード隔離
    confirm_spec = validate_spec(
        {
            "schema_version": 1,
            "depth": "full",
            "start_phase": "prepare",
            "end_phase": "finalize",
            "boundaries": [
                {"after": "prepare", "action": "auto"},
                {"after": "discover", "action": "confirm"},
                {"after": "explore", "action": "auto"},
                {"after": "validate", "action": "auto"},
            ],
        },
        SpecCapabilities(),
    )
    assert isinstance(confirm_spec, ExecutionSpec)
    s_conf = replace(state, spec=confirm_spec)
    perm_list = ["unit-a"]
    d_wait = reduce_command(
        s_conf,
        BoundaryReachedCommand(
            command_id="cmd-wait-perm",
            identity=ident,
            expected_revision=1,
            phase_visit_id="visit-d1",
            target_phase=Phase.EXPLORE,
            visit_outcome=PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            confirmation_id="conf-perm-1",
            waiting_transition_id="tr-wait-perm",
        ),
        _valid_facts(permitted_work_refs=perm_list),  # type: ignore[arg-type]
    )
    assert isinstance(d_wait, StateDelta) and d_wait.pending_confirmation is not None
    perm_list.append("unit-mutated")
    assert d_wait.pending_confirmation.permitted_work_refs == ("unit-a",)

    # evaluate_source_eligibility: list/set 入力を不変 tuple/frozenset へ隔離
    ref_b = SourceRef("scan-b", "exec-b", 5, "visit-b1")
    ident_b = _make_identity(scan_id="scan-b", exec_id="exec-b")
    ctx_art = _make_artifact("art-ctx-b", ArtifactKind.SCAN_CONTEXT, producer=ident_b)
    ev_arts_list = [ctx_art]
    head_done_set = {"w1"}
    head_unk_set = {"w2"}
    ev_b = SourceEvidenceFacts(
        source=ref_b,
        lineage_id="lineage-1",
        status="partial",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
        artifact_refs=ev_arts_list,  # type: ignore[arg-type]
    )
    head_b = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_b,
        latest_head_status="partial",
        ancestor_chain=[ref_b],  # type: ignore[arg-type]
        head_completed_work_ids=head_done_set,  # type: ignore[arg-type]
        head_sent_or_unknown_work_ids=head_unk_set,  # type: ignore[arg-type]
    )
    intent_res = validate_start_intent(
        {
            "command_id": "cmd-res-mut",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_b,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(intent_res, StartIntent)
    elig = evaluate_source_eligibility(intent_res, ev_b, head_b)
    assert isinstance(elig, SourceEligibilityResult)
    ev_arts_list.clear()
    head_done_set.add("w-mut")
    head_unk_set.add("w-mut2")
    assert elig.reused_artifact_refs == (ctx_art,)
    assert elig.completed_work_ids == frozenset({"w1"})
    assert elig.sent_or_unknown_work_ids == frozenset({"w2"})

    # reconcile_continuation_visits: list と tuple の混在を安全に処理し不変化
    ident2 = _make_identity(scan_id="scan-2", exec_id="exec-2")
    prior_v_list = list(state.phase_visits)
    prior_t_list = list(state.phase_transitions)
    rec = reconcile_continuation_visits(
        prior_v_list,  # type: ignore[arg-type]
        prior_t_list,  # type: ignore[arg-type]
        successor_identity=ident2,
        successor_revision=1,
        next_phase=Phase.DISCOVER,
        next_visit_id="visit-d2",
        resumed_transition_id="tr-res-rec",
        enter_transition_id="tr-en-rec",
        closure_transition_id="tr-cl-rec",
    )
    assert not isinstance(rec, Rejection)
    out_v, out_t = rec
    prior_v_list.clear()
    prior_t_list.clear()
    assert isinstance(out_v, tuple) and len(out_v) == 2
    assert isinstance(out_t, tuple) and len(out_t) == 4


def test_malformed_typed_nested_inputs_return_structured_rejection_without_type_error() -> None:
    """不正な型付きネスト入力（str/int/dict/不正要素/非ハッシュ要素）は TypeError ではなく Rejection を返す。"""
    state = _make_running_state(phase=Phase.DISCOVER, visit_id="visit-d1")
    ident = state.identity

    # BoundaryReachedCommand への不正なシーケンス・要素・enum
    for bad_consumed in ("art-1", 123, {"a": 1}, ["not-an-artifact"]):
        rej = reduce_command(
            state,
            BoundaryReachedCommand(
                command_id="cmd-bad-brc",
                identity=ident,
                expected_revision=1,
                phase_visit_id="visit-d1",
                target_phase=Phase.EXPLORE,
                visit_outcome=PhaseVisitOutcome.COMPLETED,
                reason_code="ok",
                consumed_artifact_refs=bad_consumed,  # type: ignore[arg-type]
                next_visit_id="visit-e1",
                exit_transition_id="tr-ex-1",
                enter_transition_id="tr-en-1",
            ),
            _valid_facts(),
        )
        assert isinstance(rej, Rejection) and rej.reason_code == "invalid_command"

    # CloseToFinalizeCommand: pending_work_ref_ids に str や不正 ID を渡した場合
    for bad_pending in ("unit-1", ["../escape"], [123]):
        rej = reduce_command(
            state,
            CloseToFinalizeCommand(
                command_id="cmd-bad-close",
                identity=ident,
                expected_revision=1,
                phase_visit_id="visit-d1",
                exit_outcome=PhaseVisitOutcome.PARTIAL,
                reason_code="stop",
                next_visit_id="visit-f1",
                exit_transition_id="tr-ex-1",
                enter_transition_id="tr-en-1",
                pending_work_ref_ids=bad_pending,  # type: ignore[arg-type]
            ),
            _valid_facts(),
        )
        assert isinstance(rej, Rejection) and rej.reason_code == "invalid_command"

    # CompleteFinalizeCommand: produced_artifact_refs に str
    s_fin = _make_running_state(phase=Phase.FINALIZE, visit_id="visit-f1")
    rej_fin = reduce_command(
        s_fin,
        CompleteFinalizeCommand(
            command_id="cmd-bad-fin",
            identity=s_fin.identity,
            expected_revision=1,
            phase_visit_id="visit-f1",
            exit_transition_id="tr-ex-f",
            terminal_status=Status.PARTIAL,
            reason_code="stop",
            produced_artifact_refs="art-1",  # type: ignore[arg-type]
        ),
        _valid_facts(),
    )
    assert isinstance(rej_fin, Rejection) and rej_fin.reason_code == "invalid_command"

    # GuardFacts.permitted_work_refs に str / 不正要素
    for bad_perm in ("unit-1", [123]):
        rej_gf = reduce_command(
            state,
            ControlCommand(
                command_id="cmd-bad-gf",
                identity=ident,
                expected_revision=1,
                kind=ControlCommandKind.PAUSE,
            ),
            _valid_facts(permitted_work_refs=bad_perm),  # type: ignore[arg-type]
        )
        assert isinstance(rej_gf, Rejection) and rej_gf.reason_code == "invalid_command"

    # evaluate_source_eligibility: str / unhashable 要素 / 不正 exhausted_dimensions
    ref_b = SourceRef("scan-b", "exec-b", 5, "visit-b1")
    resume_intent = validate_start_intent(
        {
            "command_id": "cmd-bad-src-seq",
            "kind": "checkpoint_resume",
            "execution": None,
            "source": ref_b,
            "rerun_phase": None,
            "config": {},
        }
    )
    assert isinstance(resume_intent, StartIntent)
    base_ev = SourceEvidenceFacts(
        source=ref_b,
        lineage_id="lineage-1",
        status="partial",
        adapter_supported=True,
        schema_compatible=True,
        source_readable=True,
        target_and_checks_compatible=True,
        scope_current=True,
        policy_current=True,
        auth_valid=True,
    )
    base_head = LineageHeadFacts(
        lineage_id="lineage-1",
        reconciled=True,
        latest_head=ref_b,
        latest_head_status="partial",
        ancestor_chain=(ref_b,),
    )
    assert isinstance(
        evaluate_source_eligibility(
            resume_intent,
            replace(base_ev, artifact_refs="not-a-seq"),  # type: ignore[arg-type]
            base_head,
        ),
        Rejection,
    )
    assert isinstance(
        evaluate_source_eligibility(
            resume_intent,
            base_ev,
            replace(base_head, ancestor_chain="not-a-chain"),  # type: ignore[arg-type]
        ),
        Rejection,
    )
    assert isinstance(
        evaluate_source_eligibility(
            resume_intent,
            base_ev,
            replace(base_head, head_completed_work_ids=[{"unhashable": 1}]),  # type: ignore[arg-type]
        ),
        Rejection,
    )
    bad_budget = BudgetSnapshot(
        limits={"target_requests": 100},
        used={"target_requests": 10},
        reserved={"target_requests": 0},
        exhausted_dimensions="target_requests",  # type: ignore[arg-type]
        as_of_revision=5,
    )
    assert isinstance(
        evaluate_source_eligibility(resume_intent, base_ev, replace(base_head, head_budget=bad_budget)),
        Rejection,
    )

    # validate_phase_history: 不正な predecessor_chain / PhaseVisit 内の str
    assert isinstance(
        validate_phase_history(state, predecessor_chain="bad-chain"),  # type: ignore[arg-type]
        Rejection,
    )
    bad_visit = PhaseVisit(
        visit_id="visit-d1",
        identity=ident,
        phase=Phase.DISCOVER,
        entered_revision=1,
        exited_revision=None,
        entered_snapshot=SourceRef("scan-a", "exec-a", 1, "visit-d1"),
        exited_snapshot=None,
        outcome=PhaseVisitOutcome.ACTIVE,
        reason_code=None,
        boundary_decision_ref=None,
        consumed_artifact_refs="bad-str",  # type: ignore[arg-type]
        produced_artifact_refs=(),
    )
    assert isinstance(
        validate_phase_history(replace(state, phase_visits=(bad_visit,))),
        Rejection,
    )

    # compute_coverage_view: gap_refs に str を渡しても文字分割せず Rejection を返す
    assert isinstance(
        compute_coverage_view(
            plan_revision=1,
            as_of_revision=1,
            requested_depth=Depth.FULL,
            work_refs=(),
            frontier=FrontierState.OPEN,
            gap_refs="gap-1",  # type: ignore[arg-type]
        ),
        Rejection,
    )


def test_negative_mutation_control_catches_mutable_list_retention_and_mixed_type_error() -> None:
    """旧欠陥（呼び出し元 list の保持および list+tuple 混在 TypeError）を回帰アサーションが確実に捕捉する。"""
    # 1) 旧欠陥 A: 呼び出し元 list をそのまま PhaseVisit に保持してしまうミューテーション
    def mut_retains_caller_list(state, cmd, facts):
        real = reduce_command(state, cmd, facts)
        assert isinstance(real, StateDelta)
        v0 = real.updated_visits[0]
        # dataclass __post_init__ をバイパスして元の mutable list を注入（旧挙動を再現）
        object.__setattr__(v0, "consumed_artifact_refs", cmd.consumed_artifact_refs)
        object.__setattr__(v0, "produced_artifact_refs", cmd.produced_artifact_refs)
        return real

    with pytest.raises(AssertionError):
        _assert_typed_sequence_boundary_immutable(mut_retains_caller_list)

    # 2) 旧欠陥 B: 正規化せず cmd.consumed_artifact_refs + cmd.produced_artifact_refs を連結して TypeError を起こすミューテーション
    def mut_unnormalized_concat(state, cmd, facts):
        _ = cmd.consumed_artifact_refs + cmd.produced_artifact_refs
        return reduce_command(state, cmd, facts)

    with pytest.raises(TypeError):
        _assert_typed_sequence_boundary_immutable(mut_unnormalized_concat)
