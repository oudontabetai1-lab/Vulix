"""フェーズ・深度実行契約の不変データ型および純粋検証・状態遷移リデューサ。

このモジュールは標準ライブラリのみに依存し、ファイル I/O・ネットワーク・壁時計・
乱数・ロック・ドライバ import・秘密解決・予算予約を一切行わない。
時刻、候補 ID、直前ヘッドやアーティファクトの事実はすべて呼び出し元が明示的に渡す。
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
import hashlib
import json
import math
from types import MappingProxyType
from typing import Any, Literal

EXECUTION_SCHEMA_VERSION: Literal[1] = 1
DEFAULT_CONFIRMATION_TIMEOUT_SECONDS: int = 600

# 提案理由コードの標準語彙（純粋契約層の構造化拒否・状態理由に用いる）。
REASON_CODES: frozenset[str] = frozenset({
    "stale_revision",
    "identity_mismatch",
    "unsupported_execution_contract",
    "invalid_transition",
    "stale_executable_source",
    "lineage_head_unreconciled",
    "source_done",
    "artifact_missing",
    "artifact_stale",
    "auth_revalidation_required",
    "approval_required",
    "approval_expired",
    "approval_refused",
    "scope_changed",
    "budget_exhausted",
    "unknown_action_outcome",
    "snapshot_write_failed",
    "invalid_spec",
    "invalid_start_intent",
    "invalid_command",
    "invalid_phase_history",
    "command_id_conflict",
    "lineage_active_conflict",
    "planned_depth_stop",
    "planned_boundary_stop",
})

BUDGET_DIMENSIONS: tuple[str, ...] = (
    "target_requests",
    "active_seconds",
    "work_steps",
    "concurrency",
    "llm_tokens",
    "llm_cost_usd",
)

_EMPTY_MAPPING: Mapping[str, Any] = MappingProxyType({})


class Phase(str, Enum):
    """正規の 5 段階実行フェーズ。"""

    PREPARE = "prepare"
    DISCOVER = "discover"
    EXPLORE = "explore"
    VALIDATE = "validate"
    FINALIZE = "finalize"


PHASE_ORDER: tuple[Phase, ...] = (
    Phase.PREPARE,
    Phase.DISCOVER,
    Phase.EXPLORE,
    Phase.VALIDATE,
    Phase.FINALIZE,
)
PHASE_INDEX: Mapping[Phase, int] = MappingProxyType(
    {phase: idx for idx, phase in enumerate(PHASE_ORDER)}
)
SUPPORTED_BOUNDARY_PHASES: tuple[Phase, ...] = (
    Phase.PREPARE,
    Phase.DISCOVER,
    Phase.EXPLORE,
    Phase.VALIDATE,
)

# 許可された通常フェーズ遷移辺（ローカル保存のための Finalize 遷移は別途常に許可）。
LEGAL_NON_FINALIZE_EDGES: frozenset[tuple[Phase, Phase]] = frozenset({
    (Phase.PREPARE, Phase.DISCOVER),
    (Phase.DISCOVER, Phase.EXPLORE),
    (Phase.EXPLORE, Phase.DISCOVER),
    (Phase.EXPLORE, Phase.VALIDATE),
    (Phase.VALIDATE, Phase.EXPLORE),
})

REVISIT_EDGES: frozenset[tuple[Phase, Phase]] = frozenset({
    (Phase.EXPLORE, Phase.DISCOVER),
    (Phase.VALIDATE, Phase.EXPLORE),
})


class Depth(str, Enum):
    """実行深度軸（クロール深度や権限プロファイルとは独立）。"""

    QUICK = "quick"
    ADAPTIVE = "adaptive"
    FULL = "full"


class Mode(str, Enum):
    """実行モード。"""

    NORMAL = "normal"
    AGENT = "agent"
    HYBRID = "hybrid"


class Actor(str, Enum):
    """操作主体。"""

    SCANNER = "scanner"
    BROWSER = "browser"
    AGENT = "agent"
    HUMAN = "human"


class Status(str, Enum):
    """実行状態。"""

    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    WAITING_FOR_HUMAN = "waiting_for_human"
    WAITING_FOR_AGENT = "waiting_for_agent"
    STOPPING = "stopping"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELED = "canceled"


TERMINAL_STATUSES: frozenset[Status] = frozenset({
    Status.COMPLETED,
    Status.PARTIAL,
    Status.FAILED,
    Status.CANCELED,
})

COMPAT_TERMINAL_STATUS_MAP: Mapping[Status, str] = MappingProxyType({
    Status.COMPLETED: "done",
    Status.PARTIAL: "incomplete",
    Status.CANCELED: "aborted",
    Status.FAILED: "failed",
})


class BoundaryAction(str, Enum):
    """フェーズ出口境界の動作。"""

    AUTO = "auto"
    CONFIRM = "confirm"
    STOP = "stop"


class CoverageFulfillment(str, Enum):
    """カバレッジ充足状態。"""

    UNKNOWN = "unknown"
    PARTIAL = "partial"
    SATISFIED = "satisfied"


class FrontierState(str, Enum):
    """探索フロンティアの開閉状態。"""

    OPEN = "open"
    CLOSED = "closed"
    UNKNOWN = "unknown"


class ArtifactKind(str, Enum):
    """再利用可能なフェーズ成果物種別。"""

    SCAN_CONTEXT = "scan_context"
    SURFACE_MODEL = "surface_model"
    PROBE_OBSERVATIONS = "probe_observations"
    VERIFICATION_RESULT = "verification_result"
    FINAL_MANIFEST = "final_manifest"


PHASE_REQUIRED_ARTIFACTS: Mapping[Phase, tuple[ArtifactKind, ...]] = MappingProxyType({
    Phase.PREPARE: (),
    Phase.DISCOVER: (ArtifactKind.SCAN_CONTEXT,),
    Phase.EXPLORE: (ArtifactKind.SCAN_CONTEXT, ArtifactKind.SURFACE_MODEL),
    Phase.VALIDATE: (
        ArtifactKind.SCAN_CONTEXT,
        ArtifactKind.SURFACE_MODEL,
        ArtifactKind.PROBE_OBSERVATIONS,
    ),
    Phase.FINALIZE: (),
})


class ArtifactValidity(str, Enum):
    """成果物の有効性。"""

    READY = "ready"
    STALE = "stale"
    MISSING = "missing"
    UNREADABLE = "unreadable"


class WorkState(str, Enum):
    """論理作業単位の状態。"""

    PLANNED = "planned"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    FAILED = "failed"
    CANCELED = "canceled"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"
    NOT_APPLICABLE = "not_applicable"


class PhaseVisitOutcome(str, Enum):
    """フェーズ訪問の確定結果。"""

    ACTIVE = "active"
    WAITING = "waiting"
    COMPLETED = "completed"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    FAILED = "failed"
    CANCELED = "canceled"


OPEN_VISIT_OUTCOMES: frozenset[PhaseVisitOutcome] = frozenset({
    PhaseVisitOutcome.ACTIVE,
    PhaseVisitOutcome.WAITING,
})
CLOSED_VISIT_OUTCOMES: frozenset[PhaseVisitOutcome] = frozenset({
    PhaseVisitOutcome.COMPLETED,
    PhaseVisitOutcome.PARTIAL,
    PhaseVisitOutcome.BLOCKED,
    PhaseVisitOutcome.SKIPPED,
    PhaseVisitOutcome.FAILED,
    PhaseVisitOutcome.CANCELED,
})


class TransitionOutcome(str, Enum):
    """フェーズ遷移レコードの種別。"""

    ENTERED = "entered"
    EXITED = "exited"
    WAITING = "waiting"
    APPROVED = "approved"
    REFUSED = "refused"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"
    RESUMED = "resumed"


class HistoryProvenance(str, Enum):
    """フェーズ履歴の出所区分。"""

    CANONICAL = "canonical"
    LEGACY_UNKNOWN = "legacy_unknown"


class StartIntentKind(str, Enum):
    """開始・再開・フェーズ再実行インテント種別。"""

    START = "start"
    CHECKPOINT_RESUME = "checkpoint_resume"
    PHASE_RERUN = "phase_rerun"


class ControlCommandKind(str, Enum):
    """即時制御および境界承認コマンド種別。"""

    PAUSE = "pause"
    RESUME = "resume"
    STOP_AT_SAFE_BOUNDARY = "stop_at_safe_boundary"
    CANCEL = "cancel"
    CONFIRM_BOUNDARY = "confirm_boundary"
    REFUSE_BOUNDARY = "refuse_boundary"
    CONTINUE_WITH_DEPTH = "continue_with_depth"


_ALLOWED_DEPTH_CONTINUATIONS: frozenset[tuple[Depth, Depth]] = frozenset({
    (Depth.QUICK, Depth.ADAPTIVE),
    (Depth.QUICK, Depth.FULL),
    (Depth.ADAPTIVE, Depth.FULL),
})


class BoundaryPlanUpdateKind(str, Enum):
    """現在の承認済みフェーズ完了後の境界更新種別。"""

    FINISH_CURRENT_PHASE_THEN_BOUNDARY = "finish_current_phase_then_boundary"


class ReceiptState(str, Enum):
    """コマンド受領・適用状態。"""

    REQUESTED = "requested"
    APPLIED = "applied"
    REJECTED = "rejected"


class ConfirmationDecision(str, Enum):
    """境界確認レコードの決定状態。"""

    PENDING = "pending"
    APPROVED = "approved"
    REFUSED = "refused"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class SideEffectClass(str, Enum):
    """アクションの副作用分類（unknown は Quick/Adaptive 追加実行で拒否）。"""

    OBSERVATION_ONLY = "observation_only"
    NON_DESTRUCTIVE = "non_destructive"
    STATE_CHANGING = "state_changing"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# 厳格な純粋検証ヘルパー
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:  # float に収まらない整数
        return False


def _is_valid_opaque_id(value: Any) -> bool:
    """不透明なサーバ ID を検証する（空文字・前後空白・パス区切り・制御文字を拒否）。"""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    if "/" in value or "\\" in value or ".." in value:
        return False
    for ch in value:
        # サロゲート単体は UTF-8 で保存できず、入力の誤りが保存の失敗に化ける。
        if ord(ch) < 0x20 or ord(ch) == 0x7F or 0xD800 <= ord(ch) <= 0xDFFF:
            return False
    return True


def _is_non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _freeze_value(value: Any) -> Any:
    """任意の JSON 互換構造を深く不変化する（入力は一切変更しない）。"""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    return value


def _contains_nonfinite(value: Any) -> bool:
    """ネスト構造内に NaN / Inf が含まれるか検査する。"""
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, Mapping):
        return any(_contains_nonfinite(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_nonfinite(item) for item in value)
    return False


def _to_jsonable(value: Any) -> Any:
    """フィンガープリント計算用に不変オブジェクトを正規 JSON 構造へ変換する。"""
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "__dataclass_fields__"):
        return {
            name: _to_jsonable(getattr(value, name))
            for name in value.__dataclass_fields__
        }
    if isinstance(value, Mapping):
        return {str(k): _to_jsonable(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_to_jsonable(item) for item in value), key=lambda x: json.dumps(x, sort_keys=True))
    return value


def _parse_enum(value: Any, enum_cls: type[Enum]) -> Any | None:
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        return None
    try:
        return enum_cls(value)
    except ValueError:
        return None


def _check_unknown_fields(raw: Mapping[str, Any], allowed: frozenset[str]) -> tuple[str, ...]:
    extra = set(raw.keys()) - allowed
    return tuple(sorted(str(k) for k in extra))


def _freeze_list_field(value: Any) -> Any:
    return tuple(value) if isinstance(value, list) else value


def _freeze_set_field(value: Any) -> Any:
    if isinstance(value, set):
        return frozenset(value)
    return value


def _canonical_tuple(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "invalid_command",
) -> tuple[Any, ...] | Rejection:
    """tuple または list を不変 tuple へ正規化し、それ以外（str/bytes/Mapping/スカラー等）を拒否する。"""
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(value)
    return Rejection(
        reason_code=reason_code,
        message=f"{field_name} must be a tuple or list",
        details={"field": field_name},
    )


def _canonical_id_tuple(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "invalid_command",
) -> tuple[str, ...] | Rejection:
    seq = _canonical_tuple(value, field_name=field_name, reason_code=reason_code)
    if isinstance(seq, Rejection):
        return seq
    for item in seq:
        if not _is_valid_opaque_id(item):
            return Rejection(
                reason_code=reason_code,
                message=f"{field_name} must contain valid opaque IDs",
                details={"field": field_name},
            )
    return seq


def _canonical_text_tuple(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "invalid_command",
) -> tuple[str, ...] | Rejection:
    seq = _canonical_tuple(value, field_name=field_name, reason_code=reason_code)
    if isinstance(seq, Rejection):
        return seq
    for item in seq:
        if not _is_non_empty_text(item):
            return Rejection(
                reason_code=reason_code,
                message=f"{field_name} must contain non-empty strings",
                details={"field": field_name},
            )
    return seq


def _canonical_id_frozenset(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "invalid_command",
) -> frozenset[str] | Rejection:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, (frozenset, set, tuple, list)):
        return Rejection(
            reason_code=reason_code,
            message=f"{field_name} must be a set, frozenset, tuple, or list",
            details={"field": field_name},
        )
    items: list[str] = []
    for item in value:
        if not _is_valid_opaque_id(item):
            return Rejection(
                reason_code=reason_code,
                message=f"{field_name} must contain valid opaque IDs",
                details={"field": field_name},
            )
        items.append(item)
    return frozenset(items)


def _canonical_artifact_tuple(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "invalid_command",
) -> tuple[ArtifactRef, ...] | Rejection:
    seq = _canonical_tuple(value, field_name=field_name, reason_code=reason_code)
    if isinstance(seq, Rejection):
        return seq
    validated: list[ArtifactRef] = []
    for item in seq:
        art = _validate_artifact_ref(item)
        if isinstance(art, Rejection):
            return Rejection(
                reason_code=reason_code,
                message=art.message,
                details={"field": field_name},
            )
        validated.append(art)
    return tuple(validated)


def _canonical_source_ref_tuple(
    value: Any,
    *,
    field_name: str,
    reason_code: str = "lineage_head_unreconciled",
) -> tuple[SourceRef, ...] | Rejection:
    seq = _canonical_tuple(value, field_name=field_name, reason_code=reason_code)
    if isinstance(seq, Rejection):
        return seq
    validated: list[SourceRef] = []
    for item in seq:
        ref = _validate_source_ref(item)
        if isinstance(ref, Rejection):
            return Rejection(
                reason_code=reason_code,
                message=f"malformed reference in {field_name}",
                details={"field": field_name},
            )
        validated.append(ref)
    return tuple(validated)


# ---------------------------------------------------------------------------
# 不変データ契約（型定義）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rejection:
    """構造化された拒否応答（秘密情報を含めない）。"""

    reason_code: str
    message: str
    details: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAPPING)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", _freeze_value(self.details))


@dataclass(frozen=True)
class BoundaryRule:
    """単一フェーズ出口の境界規則。"""

    after: Phase
    action: BoundaryAction


@dataclass(frozen=True)
class ExecutionSpec:
    """検証済みのフェーズ・深度実行仕様。"""

    schema_version: Literal[1]
    depth: Depth
    start_phase: Phase
    end_phase: Phase
    boundaries: tuple[BoundaryRule, ...]
    plan_review_required: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "boundaries", _freeze_list_field(self.boundaries))

    def boundary_for(self, phase: Phase) -> BoundaryAction | None:
        for rule in self.boundaries:
            if rule.after == phase:
                return rule.action
        return None


@dataclass(frozen=True)
class DepthBounds:
    """Quick / Adaptive 開始時に必須となる有限正値の上限。"""

    target_requests: int
    active_seconds: float
    work_steps: int
    concurrency: int
    llm_tokens: int | None = None
    llm_cost_usd: float | None = None


@dataclass(frozen=True)
class SpecCapabilities:
    """仕様検証時に呼び出し元が供給する機能・互換制約の事実。"""

    mode: Mode = Mode.NORMAL
    supported_modes: frozenset[Mode] = frozenset({Mode.NORMAL})
    supported_depths: frozenset[Depth] = frozenset({Depth.QUICK, Depth.ADAPTIVE, Depth.FULL})
    supported_phases: frozenset[Phase] = frozenset(PHASE_ORDER)
    supported_schema_versions: frozenset[int] = frozenset({EXECUTION_SCHEMA_VERSION})
    legacy_crawl_review: bool = False
    legacy_plan_review: bool = False
    depth_bounds: DepthBounds | None = None
    llm_evidence_assist: bool = False
    explicit_settings: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAPPING)

    def __post_init__(self) -> None:
        object.__setattr__(self, "explicit_settings", _freeze_value(self.explicit_settings))


@dataclass(frozen=True)
class ExecutionIdentity:
    """実行の所有権・系譜・リビジョン識別子。"""

    scan_id: str
    run_id: str
    lineage_id: str
    owner_epoch: int


@dataclass(frozen=True)
class SourceRef:
    """スナップショットおよびリビジョンへの修飾参照。"""

    scan_id: str
    run_id: str
    revision: int
    phase_visit_id: str | None


@dataclass(frozen=True)
class ArtifactRef:
    """フェーズ成果物への不変参照。"""

    artifact_id: str
    kind: ArtifactKind
    producer: ExecutionIdentity
    phase_visit_id: str
    plan_revision: int
    policy_revision: str
    auth_context_id: str | None
    evidence_cursor: str | None
    validity: ArtifactValidity


@dataclass(frozen=True)
class WorkRef:
    """既存の通常ユニット / Agent 作業項目への不変インデックス参照。"""

    logical_id: str
    adapter: Literal["normal", "agent"]
    phase_visit_id: str
    actor: Actor
    strategy_id: str
    dependency_refs: tuple[str, ...]
    attempt_refs: tuple[str, ...]
    state: WorkState
    reason_code: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "dependency_refs", _freeze_list_field(self.dependency_refs))
        object.__setattr__(self, "attempt_refs", _freeze_list_field(self.attempt_refs))


@dataclass(frozen=True)
class PhaseVisit:
    """フェーズ訪問の正規履歴レコード。"""

    visit_id: str
    identity: ExecutionIdentity
    phase: Phase
    entered_revision: int
    exited_revision: int | None
    entered_snapshot: SourceRef
    exited_snapshot: SourceRef | None
    outcome: PhaseVisitOutcome
    reason_code: str | None
    boundary_decision_ref: str | None
    consumed_artifact_refs: tuple[ArtifactRef, ...]
    produced_artifact_refs: tuple[ArtifactRef, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "consumed_artifact_refs", _freeze_list_field(self.consumed_artifact_refs)
        )
        object.__setattr__(
            self, "produced_artifact_refs", _freeze_list_field(self.produced_artifact_refs)
        )


PhaseVisitRecord = PhaseVisit


@dataclass(frozen=True)
class Transition:
    """フェーズ遷移の正規履歴レコード。"""

    transition_id: str
    identity: ExecutionIdentity
    committed_revision: int
    from_visit_id: str | None
    to_visit_id: str | None
    outcome: TransitionOutcome
    reason_code: str | None
    boundary_decision_ref: str | None
    artifact_refs: tuple[ArtifactRef, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "artifact_refs", _freeze_list_field(self.artifact_refs))


PhaseTransitionRecord = Transition


@dataclass(frozen=True)
class StartIntent:
    """新規開始・チェックポイント再開・フェーズ再実行の型付き要求。"""

    command_id: str
    kind: StartIntentKind
    execution: ExecutionSpec
    source: SourceRef | None
    rerun_phase: Phase | None
    config: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "config", _freeze_value(self.config))


@dataclass(frozen=True)
class ControlCommand:
    """即時制御または境界確認・拒否の型付きコマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    kind: ControlCommandKind
    phase_visit_id: str | None = None
    confirmation_id: str | None = None


@dataclass(frozen=True)
class BoundaryPlanUpdate:
    """現在フェーズ完了後の境界設定更新（即時停止とは別系統）。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    phase_visit_id: str
    kind: BoundaryPlanUpdateKind
    boundary_action: BoundaryAction
    expected_plan_revision: int


@dataclass(frozen=True)
class ContinueWithDepthCommand:
    """一時停止・待機中の無送信状態から、より深い実行深度へ継続する型付きコマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    expected_plan_revision: int
    phase_visit_id: str
    target_depth: Depth
    kind: ControlCommandKind = ControlCommandKind.CONTINUE_WITH_DEPTH


@dataclass(frozen=True)
class Receipt:
    """冪等コマンド受領・適用の永続レシート。"""

    command_id: str
    identity: ExecutionIdentity | None
    admitted_revision: int | None
    applied_revision: int | None
    state: ReceiptState
    reason_code: str | None
    request_fingerprint: str = ""
    destination_scan_id: str | None = None
    destination_run_id: str | None = None


CommandReceipt = Receipt


@dataclass(frozen=True)
class ConfirmationRecord:
    """サーバ所有の境界確認レコード（秘密値を保持しない）。"""

    confirmation_id: str
    identity: ExecutionIdentity
    phase_visit_id: str
    from_phase: Phase
    to_phase: Phase
    plan_revision: int
    policy_revision: str
    auth_context_id: str | None
    scope_revision: str
    permitted_work_refs: tuple[str, ...]
    budget_revision: str
    created_at_utc: float
    expires_at_utc: float
    monotonic_deadline: float | None
    decision: ConfirmationDecision
    decided_by: str | None = None
    decision_revision: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "permitted_work_refs", _freeze_list_field(self.permitted_work_refs)
        )


@dataclass(frozen=True)
class PlanReviewApproval:
    """Explore 送信前の計画確認承認（visit・plan_revision・depth へ永続束縛）。"""

    phase_visit_id: str
    plan_revision: int
    depth: Depth
    confirmation_id: str
    decided_by: str
    decision_revision: int


@dataclass(frozen=True)
class ControlIntent:
    """確定済みの即時制御インテント（送信フェンスを伴う）。"""

    kind: ControlCommandKind
    requested_revision: int
    boundary: str
    command_id: str


@dataclass(frozen=True)
class BoundaryPlanDirective:
    """確定済みの現在フェーズ出口計画更新（即時フェンスを張らない）。"""

    command_id: str
    phase_visit_id: str
    kind: BoundaryPlanUpdateKind
    boundary_action: BoundaryAction
    plan_revision: int
    ui_notice: str = "current phase work continues"


@dataclass(frozen=True)
class ResumeCursor:
    """中断位置と未処理作業参照の再開カーソル。"""

    phase: Phase
    phase_visit_id: str
    pending_work_ref_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "pending_work_ref_ids", _freeze_list_field(self.pending_work_ref_ids)
        )


@dataclass(frozen=True)
class BudgetSnapshot:
    """共有予算台帳の読み取りスナップショット（null は未指定であり 0 ではない）。"""

    limits: Mapping[str, int | float | None]
    used: Mapping[str, int | float | None]
    reserved: Mapping[str, int | float | None]
    exhausted_dimensions: tuple[str, ...]
    as_of_revision: int

    def __post_init__(self) -> None:
        if isinstance(self.limits, Mapping):
            object.__setattr__(self, "limits", _freeze_value(self.limits))
        if isinstance(self.used, Mapping):
            object.__setattr__(self, "used", _freeze_value(self.used))
        if isinstance(self.reserved, Mapping):
            object.__setattr__(self, "reserved", _freeze_value(self.reserved))
        object.__setattr__(
            self, "exhausted_dimensions", _freeze_list_field(self.exhausted_dimensions)
        )

    def remaining_for(self, dimension: str) -> float | None:
        limit = self.limits.get(dimension)
        if limit is None:
            return None
        used = self.used.get(dimension) or 0
        reserved = self.reserved.get(dimension) or 0
        return float(limit) - (float(used) + float(reserved))


@dataclass(frozen=True)
class CoverageCounts:
    """論理必須義務ごとの排他バケット件数。"""

    complete: int
    running: int
    waiting: int
    failed: int
    blocked: int
    unknown: int
    unexecuted: int


@dataclass(frozen=True)
class CoverageView:
    """義務単位の進捗・充足射影。"""

    plan_revision: int
    as_of_revision: int
    requested_depth: Depth
    known_required_count: int | None
    required_counts: CoverageCounts
    optional_count: int
    not_applicable_count: int
    frontier: FrontierState
    fulfillment: CoverageFulfillment
    full_fulfillment: CoverageFulfillment
    known_plan_fraction: float | None
    gap_refs: tuple[str, ...]
    current_work_refs: tuple[str, ...]
    next_work_refs: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "gap_refs", _freeze_list_field(self.gap_refs))
        object.__setattr__(self, "current_work_refs", _freeze_list_field(self.current_work_refs))
        object.__setattr__(self, "next_work_refs", _freeze_list_field(self.next_work_refs))


@dataclass(frozen=True)
class ExecutionState:
    """フェーズ対応スナップショットの不変状態。"""

    schema_version: Literal[1]
    identity: ExecutionIdentity
    revision: int
    plan_revision: int
    spec: ExecutionSpec
    source: SourceRef | None
    inherited_head: SourceRef | None
    previous_commit: SourceRef | None
    phase: Phase
    phase_visit_id: str
    phase_visits: tuple[PhaseVisit, ...]
    phase_transitions: tuple[Transition, ...]
    phase_history_provenance: HistoryProvenance
    status: Status
    reason_code: str | None
    resume_cursor: ResumeCursor | None
    admission_closed: bool
    control_intent: ControlIntent | None
    boundary_plan_update: BoundaryPlanDirective | None
    pending_confirmation: ConfirmationRecord | None
    work_refs: tuple[WorkRef, ...]
    artifact_refs: tuple[ArtifactRef, ...]
    budget_ref: str
    coverage: CoverageView | None
    receipts: Mapping[str, Receipt] = field(default_factory=lambda: _EMPTY_MAPPING)
    plan_review_approval: PlanReviewApproval | None = None

    def is_plan_review_approved(self) -> bool:
        """現在の (phase_visit_id, plan_revision, depth) に対する計画確認が完了しているか。"""
        if not self.spec.plan_review_required:
            return True
        ap = self.plan_review_approval
        return (
            ap is not None
            and self.phase == Phase.EXPLORE
            and ap.phase_visit_id == self.phase_visit_id
            and ap.plan_revision == self.plan_revision
            and ap.depth == self.spec.depth
        )

    def __post_init__(self) -> None:
        object.__setattr__(self, "phase_visits", _freeze_list_field(self.phase_visits))
        object.__setattr__(self, "phase_transitions", _freeze_list_field(self.phase_transitions))
        object.__setattr__(self, "work_refs", _freeze_list_field(self.work_refs))
        object.__setattr__(self, "artifact_refs", _freeze_list_field(self.artifact_refs))
        if isinstance(self.receipts, Mapping):
            object.__setattr__(self, "receipts", _freeze_value(self.receipts))


# ---------------------------------------------------------------------------
# 呼び出し元が供給する明示的な不変ガード事実・内部遷移コマンド・戻り値
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceEvidenceFacts:
    """要求された証跡ソースについて呼び出し元が供給する不変事実。"""

    source: SourceRef
    lineage_id: str
    status: str
    adapter_supported: bool
    schema_compatible: bool
    source_readable: bool
    target_and_checks_compatible: bool
    scope_current: bool
    policy_current: bool
    auth_valid: bool
    auth_required: bool = False
    allow_waiting_for_auth_revalidation: bool = False
    artifact_refs: tuple[ArtifactRef, ...] = ()
    required_artifact_kinds: tuple[ArtifactKind, ...] = ()
    evidence_budget: BudgetSnapshot | None = None
    evidence_completed_work_ids: frozenset[str] = frozenset()
    evidence_sent_or_unknown_work_ids: frozenset[str] = frozenset()
    history_provenance: HistoryProvenance = HistoryProvenance.CANONICAL
    snapshot_digest: str | None = None


@dataclass(frozen=True)
class LineageHeadFacts:
    """系譜の最新実行可能ヘッドについて呼び出し元が供給する不変事実。"""

    lineage_id: str
    reconciled: bool
    latest_head: SourceRef | None = None
    latest_head_status: str | None = None
    latest_head_digest: str | None = None
    unreconciled_reason: str | None = None
    conflicting_heads: tuple[SourceRef, ...] = ()
    active_writer_conflict: bool = False
    ancestor_chain: tuple[SourceRef, ...] = ()
    head_budget: BudgetSnapshot | None = None
    candidate_estimated_cost: Mapping[str, int | float] = field(default_factory=lambda: _EMPTY_MAPPING)
    head_completed_work_ids: frozenset[str] = frozenset()
    head_sent_or_unknown_work_ids: frozenset[str] = frozenset()
    candidate_auto_replay_work_ids: frozenset[str] = frozenset()
    head_history_provenance: HistoryProvenance = HistoryProvenance.CANONICAL
    existing_receipts: Mapping[str, Receipt] = field(default_factory=lambda: _EMPTY_MAPPING)
    # 書き手の lock を実際に取れて、誰も持っていないと確かめたときだけ True。
    writer_absent: bool = False
    head_control_kind: ControlCommandKind | None = None
    head_confirmation: ConfirmationRecord | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "candidate_estimated_cost", _freeze_value(self.candidate_estimated_cost)
        )
        object.__setattr__(self, "existing_receipts", _freeze_value(self.existing_receipts))


@dataclass(frozen=True)
class SourceEligibilityResult:
    """ソース適格性評価の受理結果（実行系は最新ヘッドの会計と履歴を継承する）。"""

    eligible: bool
    intent_kind: StartIntentKind
    evidence_source: SourceRef | None
    inherited_head: SourceRef | None
    previous_commit: SourceRef | None
    inherited_budget: BudgetSnapshot | None
    completed_work_ids: frozenset[str]
    sent_or_unknown_work_ids: frozenset[str]
    unknown_blocks_auto_replay: bool
    reused_artifact_refs: tuple[ArtifactRef, ...]
    requires_human_auth_revalidation: bool
    initial_status: Status
    inherited_history_provenance: HistoryProvenance
    reason_code: str | None = None
    is_duplicate_replay: bool = False
    duplicate_receipt: Receipt | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "completed_work_ids", _freeze_set_field(self.completed_work_ids)
        )
        object.__setattr__(
            self, "sent_or_unknown_work_ids", _freeze_set_field(self.sent_or_unknown_work_ids)
        )
        object.__setattr__(
            self, "reused_artifact_refs", _freeze_list_field(self.reused_artifact_refs)
        )


@dataclass(frozen=True)
class GuardFacts:
    """リデューサおよびアクション評価へ呼び出し元が供給する不変の実行時事実。"""

    current_owner_epoch: int
    now_utc: float | None = None
    now_monotonic: float | None = None
    grant_remaining_seconds: float | None = None
    session_remaining_seconds: float | None = None
    restarted: bool = False
    disconnected: bool = False
    clock_uncertain_or_backward: bool = False
    in_flight_actions: int = 0
    grants_valid: bool = True
    session_valid: bool = True
    scope_valid: bool = True
    policy_valid: bool = True
    artifacts_valid: bool = True
    budget_available: bool = True
    revisit_budget_available: bool = True
    preapproved_for_auto: bool = True
    plan_review_completed: bool = True
    policy_revision: str = "policy-1"
    scope_revision: str = "scope-1"
    budget_revision: str = "budget-1"
    auth_context_id: str | None = None
    permitted_work_refs: tuple[str, ...] = ()
    decided_by: str | None = None
    next_visit_id: str | None = None
    exit_transition_id: str | None = None
    enter_transition_id: str | None = None
    transition_id: str | None = None
    visit_work_count: int | None = None
    empty_work_explicit_reason: str | None = None
    local_save_succeeded: bool = True
    has_required_gaps: bool = False
    full_coverage_satisfied: bool = False
    # アクション単位の評価事実
    registered_capability: bool = True
    action_in_scope: bool = True
    prerequisites_current: bool = True
    explicit_approval_covers: bool = True
    side_effect_class: SideEffectClass = SideEffectClass.NON_DESTRUCTIVE
    requires_llm_generated_payload: bool = False
    depth_bounds_finite_positive: bool = True


@dataclass(frozen=True)
class BoundaryReachedCommand:
    """フェーズ出口到達時のリデューサ遷移コマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    phase_visit_id: str
    target_phase: Phase
    visit_outcome: PhaseVisitOutcome
    reason_code: str
    consumed_artifact_refs: tuple[ArtifactRef, ...] = ()
    produced_artifact_refs: tuple[ArtifactRef, ...] = ()
    next_visit_id: str | None = None
    exit_transition_id: str | None = None
    enter_transition_id: str | None = None
    confirmation_id: str | None = None
    waiting_transition_id: str | None = None


@dataclass(frozen=True)
class OpenPlanConfirmationCommand:
    """Explore 送信前の計画確認待ちを開始する型付きコマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    phase_visit_id: str
    confirmation_id: str
    waiting_transition_id: str | None = None


@dataclass(frozen=True)
class ExpireConfirmationCommand:
    """保留中確認の期限切れ・再起動・切断・時計異常による失効コマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    confirmation_id: str
    transition_id: str
    reason_code: str = "approval_expired"


@dataclass(frozen=True)
class CloseToFinalizeCommand:
    """拒否・失効・停止・中断後に現在訪問を閉じて Finalize へ遷移するコマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    phase_visit_id: str
    exit_outcome: PhaseVisitOutcome
    reason_code: str
    next_visit_id: str
    exit_transition_id: str
    enter_transition_id: str
    consumed_artifact_refs: tuple[ArtifactRef, ...] = ()
    produced_artifact_refs: tuple[ArtifactRef, ...] = ()
    pending_work_ref_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class CompleteFinalizeCommand:
    """Finalize 訪問を閉じ、実行を終端状態へ確定するコマンド。"""

    command_id: str
    identity: ExecutionIdentity
    expected_revision: int
    phase_visit_id: str
    exit_transition_id: str
    terminal_status: Status
    reason_code: str
    produced_artifact_refs: tuple[ArtifactRef, ...] = ()


@dataclass(frozen=True)
class StateDelta:
    """reduce_command が返す不変の状態差分（元状態は変更しない）。"""

    expected_revision: int
    next_revision: int
    next_plan_revision: int
    status: Status
    reason_code: str | None
    phase: Phase
    phase_visit_id: str
    admission_closed: bool
    control_intent: ControlIntent | None
    boundary_plan_update: BoundaryPlanDirective | None
    pending_confirmation: ConfirmationRecord | None
    resume_cursor: ResumeCursor | None
    updated_visits: tuple[PhaseVisit, ...]
    appended_transitions: tuple[Transition, ...]
    receipt: Receipt
    is_duplicate_replay: bool = False
    changed_fields: tuple[str, ...] = ()
    next_spec: ExecutionSpec | None = None
    next_plan_review_approval: PlanReviewApproval | None = None
    update_plan_review_approval: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "updated_visits", _freeze_list_field(self.updated_visits))
        object.__setattr__(
            self, "appended_transitions", _freeze_list_field(self.appended_transitions)
        )
        object.__setattr__(self, "changed_fields", _freeze_list_field(self.changed_fields))


@dataclass(frozen=True)
class ActionDecision:
    """アクション実行可否の純粋評価結果。"""

    allowed: bool
    reason_code: str | None = None
    details: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAPPING)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", _freeze_value(self.details))


@dataclass(frozen=True)
class PhaseSummary:
    """単一フェーズの正規履歴サマリ（過去の完了が後続の partial を覆い隠さない）。"""

    phase: Phase
    status: str
    visit_count: int
    prior_visit_count: int
    latest_visit_id: str | None
    latest_outcome: PhaseVisitOutcome | None
    has_incomplete_visit: bool
    visit_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "visit_ids", _freeze_list_field(self.visit_ids))


@dataclass(frozen=True)
class PhaseHistorySummary:
    """validate_phase_history が返す不変の履歴検証結果。"""

    provenance: HistoryProvenance
    visits_by_phase: Mapping[Phase, tuple[PhaseVisit, ...]]
    phase_summaries: Mapping[Phase, PhaseSummary]
    open_visit_id: str | None
    total_visits: int
    total_transitions: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "visits_by_phase", _freeze_value(self.visits_by_phase))
        object.__setattr__(self, "phase_summaries", _freeze_value(self.phase_summaries))


# ---------------------------------------------------------------------------
# 正規化・フィンガープリント・補助検証関数
# ---------------------------------------------------------------------------


def command_fingerprint(command: Any) -> str:
    """コマンドの意味的本体から決定的な SHA-256 フィンガープリントを生成する。"""
    payload = {
        "type": type(command).__name__,
        "body": _to_jsonable(command),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def source_ref_to_dict(ref: SourceRef) -> dict[str, Any]:
    """安全な SourceRef 辞書射影を返す。"""
    return {
        "scan_id": ref.scan_id,
        "run_id": ref.run_id,
        "revision": ref.revision,
        "phase_visit_id": ref.phase_visit_id,
    }


def is_phase_in_selected_span(spec: ExecutionSpec, phase: Phase) -> bool:
    """指定フェーズが選択範囲内にあるか判定する。"""
    return PHASE_INDEX[spec.start_phase] <= PHASE_INDEX[phase] <= PHASE_INDEX[spec.end_phase]


def can_auto_revisit_phase(spec: ExecutionSpec, target_phase: Phase) -> bool:
    """自動再訪・遷移が選択スパン内で許可されるか判定する（Finalize は常に許可）。"""
    if target_phase == Phase.FINALIZE:
        return True
    return is_phase_in_selected_span(spec, target_phase)


def compute_capped_confirmation_ttl(
    *,
    default_seconds: int | float = DEFAULT_CONFIRMATION_TIMEOUT_SECONDS,
    grant_remaining_seconds: int | float | None = None,
    session_remaining_seconds: int | float | None = None,
) -> float | Rejection:
    """確認待機の上限秒数を 600 秒デフォルトかつ grant/session 残存時間で切り詰めて返す。"""
    if not _is_finite_number(default_seconds) or default_seconds <= 0:
        return Rejection(
            reason_code="invalid_command",
            message="default confirmation timeout must be a finite positive number",
            details={"field": "default_seconds"},
        )
    if default_seconds > DEFAULT_CONFIRMATION_TIMEOUT_SECONDS:
        return Rejection(
            reason_code="invalid_command",
            message="confirmation timeout cannot exceed 600 seconds",
            details={"max_seconds": DEFAULT_CONFIRMATION_TIMEOUT_SECONDS},
        )
    candidates = [float(default_seconds)]
    for name, val in (
        ("grant_remaining_seconds", grant_remaining_seconds),
        ("session_remaining_seconds", session_remaining_seconds),
    ):
        if val is None:
            continue
        if not _is_finite_number(val):
            return Rejection(
                reason_code="invalid_command",
                message=f"{name} must be a finite number",
                details={"field": name},
            )
        if val <= 0:
            return Rejection(
                reason_code="approval_expired",
                message=f"{name} is already exhausted",
                details={"field": name},
            )
        candidates.append(float(val))
    return min(candidates)


def _validate_identity(raw: Any) -> ExecutionIdentity | Rejection:
    if isinstance(raw, ExecutionIdentity):
        scan_id = raw.scan_id
        run_id = raw.run_id
        lineage_id = raw.lineage_id
        owner_epoch = raw.owner_epoch
    elif isinstance(raw, Mapping):
        extra = _check_unknown_fields(raw, frozenset({"scan_id", "run_id", "lineage_id", "owner_epoch"}))
        if extra:
            return Rejection(
                reason_code="invalid_command",
                message="unknown fields in identity",
                details={"unknown_fields": extra},
            )
        if not {"scan_id", "run_id", "lineage_id", "owner_epoch"}.issubset(raw.keys()):
            return Rejection(
                reason_code="invalid_command",
                message="missing required identity fields",
            )
        scan_id = raw["scan_id"]
        run_id = raw["run_id"]
        lineage_id = raw["lineage_id"]
        owner_epoch = raw["owner_epoch"]
    else:
        return Rejection(reason_code="invalid_command", message="identity must be ExecutionIdentity or mapping")

    if not (_is_valid_opaque_id(scan_id) and _is_valid_opaque_id(run_id) and _is_valid_opaque_id(lineage_id)):
        return Rejection(
            reason_code="identity_mismatch",
            message="identity fields must be valid opaque IDs",
        )
    if not _is_strict_int(owner_epoch) or owner_epoch < 0:
        return Rejection(
            reason_code="invalid_command",
            message="owner_epoch must be a non-negative integer",
            details={"field": "owner_epoch"},
        )
    return ExecutionIdentity(
        scan_id=scan_id,
        run_id=run_id,
        lineage_id=lineage_id,
        owner_epoch=owner_epoch,
    )


def _validate_source_ref(raw: Any) -> SourceRef | Rejection:
    if isinstance(raw, SourceRef):
        scan_id = raw.scan_id
        run_id = raw.run_id
        revision = raw.revision
        phase_visit_id = raw.phase_visit_id
    elif isinstance(raw, Mapping):
        allowed = frozenset({"scan_id", "run_id", "revision", "phase_visit_id"})
        extra = _check_unknown_fields(raw, allowed)
        if extra:
            return Rejection(
                reason_code="invalid_start_intent",
                message="unknown fields in source reference",
                details={"unknown_fields": extra},
            )
        if not {"scan_id", "run_id", "revision"}.issubset(raw.keys()):
            return Rejection(
                reason_code="invalid_start_intent",
                message="missing required fields in source reference",
            )
        scan_id = raw["scan_id"]
        run_id = raw["run_id"]
        revision = raw["revision"]
        phase_visit_id = raw.get("phase_visit_id")
    else:
        return Rejection(reason_code="invalid_start_intent", message="source must be SourceRef or mapping")

    if not (_is_valid_opaque_id(scan_id) and _is_valid_opaque_id(run_id)):
        return Rejection(
            reason_code="identity_mismatch",
            message="source reference IDs must be valid opaque IDs",
        )
    if not _is_strict_int(revision) or revision < 0:
        return Rejection(
            reason_code="invalid_start_intent",
            message="source revision must be a non-negative integer",
            details={"field": "revision"},
        )
    if phase_visit_id is not None and not _is_valid_opaque_id(phase_visit_id):
        return Rejection(
            reason_code="identity_mismatch",
            message="source phase_visit_id must be a valid opaque ID or None",
        )
    return SourceRef(
        scan_id=scan_id,
        run_id=run_id,
        revision=revision,
        phase_visit_id=phase_visit_id,
    )


def _validate_artifact_ref(ref: Any) -> ArtifactRef | Rejection:
    if not isinstance(ref, ArtifactRef):
        return Rejection(reason_code="invalid_phase_history", message="artifact_ref must be ArtifactRef")
    if not _is_valid_opaque_id(ref.artifact_id) or not _is_valid_opaque_id(ref.phase_visit_id):
        return Rejection(reason_code="invalid_phase_history", message="invalid artifact_id or phase_visit_id")
    if not isinstance(ref.kind, ArtifactKind) or not isinstance(ref.validity, ArtifactValidity):
        return Rejection(reason_code="invalid_phase_history", message="invalid artifact kind or validity")
    prod = _validate_identity(ref.producer)
    if isinstance(prod, Rejection):
        return prod
    if not _is_strict_int(ref.plan_revision) or ref.plan_revision < 0:
        return Rejection(reason_code="invalid_phase_history", message="artifact plan_revision must be non-negative int")
    if not _is_non_empty_text(ref.policy_revision):
        return Rejection(reason_code="invalid_phase_history", message="artifact policy_revision must be non-empty")
    if ref.auth_context_id is not None and not _is_valid_opaque_id(ref.auth_context_id):
        return Rejection(reason_code="invalid_phase_history", message="invalid artifact auth_context_id")
    if ref.evidence_cursor is not None and not _is_non_empty_text(ref.evidence_cursor):
        return Rejection(reason_code="invalid_phase_history", message="invalid artifact evidence_cursor")
    return ref


def _validate_depth_bounds(bounds: Any, *, require_llm: bool) -> DepthBounds | Rejection:
    if bounds is None:
        return Rejection(
            reason_code="invalid_spec",
            message="Quick and Adaptive depths require finite positive execution bounds",
            details={"field": "depth_bounds"},
        )
    if isinstance(bounds, DepthBounds):
        target_requests = bounds.target_requests
        active_seconds = bounds.active_seconds
        work_steps = bounds.work_steps
        concurrency = bounds.concurrency
        llm_tokens = bounds.llm_tokens
        llm_cost_usd = bounds.llm_cost_usd
    elif isinstance(bounds, Mapping):
        allowed = frozenset({
            "target_requests",
            "active_seconds",
            "work_steps",
            "concurrency",
            "llm_tokens",
            "llm_cost_usd",
        })
        extra = _check_unknown_fields(bounds, allowed)
        if extra:
            return Rejection(
                reason_code="invalid_spec",
                message="unknown fields in depth_bounds",
                details={"unknown_fields": extra},
            )
        target_requests = bounds.get("target_requests")
        active_seconds = bounds.get("active_seconds")
        work_steps = bounds.get("work_steps")
        concurrency = bounds.get("concurrency")
        llm_tokens = bounds.get("llm_tokens")
        llm_cost_usd = bounds.get("llm_cost_usd")
    else:
        return Rejection(reason_code="invalid_spec", message="depth_bounds must be DepthBounds or mapping")

    if not _is_strict_int(target_requests) or target_requests <= 0:
        return Rejection(
            reason_code="invalid_spec",
            message="target_requests must be a positive integer",
            details={"field": "target_requests"},
        )
    if not _is_finite_number(active_seconds) or active_seconds <= 0:
        return Rejection(
            reason_code="invalid_spec",
            message="active_seconds must be a finite positive number",
            details={"field": "active_seconds"},
        )
    if not _is_strict_int(work_steps) or work_steps <= 0:
        return Rejection(
            reason_code="invalid_spec",
            message="work_steps must be a positive integer",
            details={"field": "work_steps"},
        )
    if not _is_strict_int(concurrency) or concurrency <= 0:
        return Rejection(
            reason_code="invalid_spec",
            message="concurrency must be a positive integer",
            details={"field": "concurrency"},
        )
    if llm_tokens is not None and (not _is_strict_int(llm_tokens) or llm_tokens <= 0):
        return Rejection(
            reason_code="invalid_spec",
            message="llm_tokens must be a positive integer when provided",
            details={"field": "llm_tokens"},
        )
    if llm_cost_usd is not None and (not _is_finite_number(llm_cost_usd) or llm_cost_usd <= 0):
        return Rejection(
            reason_code="invalid_spec",
            message="llm_cost_usd must be a finite positive number when provided",
            details={"field": "llm_cost_usd"},
        )
    if require_llm and (llm_tokens is None or llm_cost_usd is None):
        return Rejection(
            reason_code="invalid_spec",
            message="LLM evidence assistance requires finite positive llm_tokens and llm_cost_usd",
            details={"field": "llm_limits"},
        )
    return DepthBounds(
        target_requests=target_requests,
        active_seconds=float(active_seconds),
        work_steps=work_steps,
        concurrency=concurrency,
        llm_tokens=llm_tokens,
        llm_cost_usd=float(llm_cost_usd) if llm_cost_usd is not None else None,
    )


def _validate_capabilities(capabilities: Any) -> SpecCapabilities | Rejection:
    if capabilities is None:
        return SpecCapabilities()
    if isinstance(capabilities, SpecCapabilities):
        if not isinstance(capabilities.mode, Mode):
            return Rejection(reason_code="invalid_spec", message="invalid mode in capabilities")
        if not isinstance(capabilities.legacy_crawl_review, bool) or not isinstance(
            capabilities.legacy_plan_review, bool
        ):
            return Rejection(reason_code="invalid_spec", message="legacy review flags must be bool")
        if not isinstance(capabilities.llm_evidence_assist, bool):
            return Rejection(reason_code="invalid_spec", message="llm_evidence_assist must be bool")
        for col_name, col_val, enum_cls in (
            ("supported_modes", capabilities.supported_modes, Mode),
            ("supported_depths", capabilities.supported_depths, Depth),
            ("supported_phases", capabilities.supported_phases, Phase),
        ):
            if isinstance(col_val, (str, bytes, Mapping)) or not isinstance(col_val, (frozenset, set, tuple, list)):
                return Rejection(reason_code="invalid_spec", message=f"{col_name} must be a collection")
            if any(not isinstance(item, enum_cls) for item in col_val):
                return Rejection(reason_code="invalid_spec", message=f"invalid value in {col_name}")
        if isinstance(capabilities.supported_schema_versions, (str, bytes, Mapping)) or not isinstance(
            capabilities.supported_schema_versions, (frozenset, set, tuple, list)
        ):
            return Rejection(reason_code="invalid_spec", message="supported_schema_versions must be a collection")
        if any(not _is_strict_int(v) or v <= 0 for v in capabilities.supported_schema_versions):
            return Rejection(reason_code="invalid_spec", message="supported_schema_versions must contain positive ints")
        if not isinstance(capabilities.explicit_settings, Mapping):
            return Rejection(reason_code="invalid_spec", message="explicit_settings must be a mapping")
        if _contains_nonfinite(capabilities.explicit_settings):
            return Rejection(reason_code="invalid_spec", message="non-finite numeric value in explicit_settings")
        return SpecCapabilities(
            mode=capabilities.mode,
            supported_modes=frozenset(capabilities.supported_modes),
            supported_depths=frozenset(capabilities.supported_depths),
            supported_phases=frozenset(capabilities.supported_phases),
            supported_schema_versions=frozenset(capabilities.supported_schema_versions),
            legacy_crawl_review=capabilities.legacy_crawl_review,
            legacy_plan_review=capabilities.legacy_plan_review,
            depth_bounds=capabilities.depth_bounds,
            llm_evidence_assist=capabilities.llm_evidence_assist,
            explicit_settings=capabilities.explicit_settings,
        )
    if not isinstance(capabilities, Mapping):
        return Rejection(reason_code="invalid_spec", message="capabilities must be SpecCapabilities or mapping")

    allowed = frozenset({
        "mode",
        "supported_modes",
        "supported_depths",
        "supported_phases",
        "supported_schema_versions",
        "legacy_crawl_review",
        "legacy_plan_review",
        "depth_bounds",
        "llm_evidence_assist",
        "explicit_settings",
    })
    extra = _check_unknown_fields(capabilities, allowed)
    if extra:
        return Rejection(
            reason_code="invalid_spec",
            message="unknown fields in capabilities",
            details={"unknown_fields": extra},
        )
    mode = _parse_enum(capabilities.get("mode", Mode.NORMAL), Mode)
    if mode is None:
        return Rejection(reason_code="invalid_spec", message="invalid mode in capabilities")

    raw_modes = capabilities.get("supported_modes", (Mode.NORMAL,))
    if isinstance(raw_modes, (str, bytes)) or not isinstance(raw_modes, (Sequence, set, frozenset)):
        return Rejection(reason_code="invalid_spec", message="supported_modes must be a collection")
    modes_parsed: set[Mode] = set()
    for item in raw_modes:
        m = _parse_enum(item, Mode)
        if m is None:
            return Rejection(reason_code="invalid_spec", message="invalid value in supported_modes")
        modes_parsed.add(m)

    raw_depths = capabilities.get("supported_depths", tuple(Depth))
    if isinstance(raw_depths, (str, bytes)) or not isinstance(raw_depths, (Sequence, set, frozenset)):
        return Rejection(reason_code="invalid_spec", message="supported_depths must be a collection")
    depths_parsed: set[Depth] = set()
    for item in raw_depths:
        d = _parse_enum(item, Depth)
        if d is None:
            return Rejection(reason_code="invalid_spec", message="invalid value in supported_depths")
        depths_parsed.add(d)

    raw_phases = capabilities.get("supported_phases", PHASE_ORDER)
    if isinstance(raw_phases, (str, bytes)) or not isinstance(raw_phases, (Sequence, set, frozenset)):
        return Rejection(reason_code="invalid_spec", message="supported_phases must be a collection")
    phases_parsed: set[Phase] = set()
    for item in raw_phases:
        p = _parse_enum(item, Phase)
        if p is None:
            return Rejection(reason_code="invalid_spec", message="invalid value in supported_phases")
        phases_parsed.add(p)

    raw_versions = capabilities.get("supported_schema_versions", (EXECUTION_SCHEMA_VERSION,))
    if isinstance(raw_versions, (str, bytes)) or not isinstance(raw_versions, (Sequence, set, frozenset)):
        return Rejection(reason_code="invalid_spec", message="supported_schema_versions must be a collection")
    versions_parsed: set[int] = set()
    for item in raw_versions:
        if not _is_strict_int(item) or item <= 0:
            return Rejection(reason_code="invalid_spec", message="supported_schema_versions must contain positive ints")
        versions_parsed.add(item)

    legacy_crawl = capabilities.get("legacy_crawl_review", False)
    legacy_plan = capabilities.get("legacy_plan_review", False)
    llm_assist = capabilities.get("llm_evidence_assist", False)
    if not (isinstance(legacy_crawl, bool) and isinstance(legacy_plan, bool) and isinstance(llm_assist, bool)):
        return Rejection(reason_code="invalid_spec", message="boolean flags in capabilities must be strict bool")

    explicit_settings = capabilities.get("explicit_settings", _EMPTY_MAPPING)
    if not isinstance(explicit_settings, Mapping):
        return Rejection(reason_code="invalid_spec", message="explicit_settings must be a mapping")
    if _contains_nonfinite(explicit_settings):
        return Rejection(reason_code="invalid_spec", message="non-finite numeric value in explicit_settings")

    raw_bounds = capabilities.get("depth_bounds")
    parsed_bounds: DepthBounds | None = None
    if raw_bounds is not None:
        validated_bounds = _validate_depth_bounds(raw_bounds, require_llm=False)
        if isinstance(validated_bounds, Rejection):
            return validated_bounds
        parsed_bounds = validated_bounds

    return SpecCapabilities(
        mode=mode,
        supported_modes=frozenset(modes_parsed),
        supported_depths=frozenset(depths_parsed),
        supported_phases=frozenset(phases_parsed),
        supported_schema_versions=frozenset(versions_parsed),
        legacy_crawl_review=legacy_crawl,
        legacy_plan_review=legacy_plan,
        depth_bounds=parsed_bounds,
        llm_evidence_assist=llm_assist,
        explicit_settings=explicit_settings,
    )


def _validate_budget_snapshot(budget: BudgetSnapshot) -> BudgetSnapshot | Rejection:
    if not isinstance(budget, BudgetSnapshot):
        return Rejection(reason_code="invalid_command", message="budget must be BudgetSnapshot")
    if not _is_strict_int(budget.as_of_revision) or budget.as_of_revision < 0:
        return Rejection(reason_code="invalid_command", message="budget as_of_revision must be non-negative int")
    for name, mapping in (
        ("limits", budget.limits),
        ("used", budget.used),
        ("reserved", budget.reserved),
    ):
        if not isinstance(mapping, Mapping):
            return Rejection(
                reason_code="invalid_command",
                message=f"budget {name} must be a mapping",
                details={"field": name},
            )
        for dim, val in mapping.items():
            if dim not in BUDGET_DIMENSIONS:
                return Rejection(
                    reason_code="invalid_command",
                    message=f"unknown budget dimension in {name}",
                    details={"dimension": dim},
                )
            if val is None:
                continue
            if not _is_finite_number(val) or val < 0:
                return Rejection(
                    reason_code="invalid_command",
                    message=f"budget {name}.{dim} must be a finite non-negative number or None",
                    details={"field": f"{name}.{dim}"},
                )
    exhausted = _canonical_tuple(
        budget.exhausted_dimensions,
        field_name="exhausted_dimensions",
        reason_code="invalid_command",
    )
    if isinstance(exhausted, Rejection):
        return exhausted
    for dim in exhausted:
        if dim not in BUDGET_DIMENSIONS:
            return Rejection(
                reason_code="invalid_command",
                message="unknown dimension in exhausted_dimensions",
                details={"dimension": dim},
            )
    return BudgetSnapshot(
        limits=budget.limits,
        used=budget.used,
        reserved=budget.reserved,
        exhausted_dimensions=exhausted,
        as_of_revision=budget.as_of_revision,
    )


def _validate_work_ref(work: Any, *, reason_code: str = "invalid_command") -> WorkRef | Rejection:
    if not isinstance(work, WorkRef):
        return Rejection(reason_code=reason_code, message="work_ref must be WorkRef")
    if not _is_valid_opaque_id(work.logical_id) or not _is_valid_opaque_id(work.phase_visit_id):
        return Rejection(reason_code=reason_code, message="invalid work_ref logical_id or phase_visit_id")
    if work.adapter not in ("normal", "agent"):
        return Rejection(reason_code=reason_code, message="invalid work_ref adapter")
    if not isinstance(work.actor, Actor) or not isinstance(work.state, WorkState):
        return Rejection(reason_code=reason_code, message="invalid work_ref actor or state")
    if not _is_non_empty_text(work.strategy_id):
        return Rejection(reason_code=reason_code, message="invalid work_ref strategy_id")
    dep_refs = _canonical_id_tuple(
        work.dependency_refs, field_name="dependency_refs", reason_code=reason_code
    )
    if isinstance(dep_refs, Rejection):
        return dep_refs
    att_refs = _canonical_id_tuple(
        work.attempt_refs, field_name="attempt_refs", reason_code=reason_code
    )
    if isinstance(att_refs, Rejection):
        return att_refs
    if work.reason_code is not None and not _is_non_empty_text(work.reason_code):
        return Rejection(reason_code=reason_code, message="invalid work_ref reason_code")
    return replace(work, dependency_refs=dep_refs, attempt_refs=att_refs)


def _validate_guard_facts(guard_facts: Any) -> GuardFacts | Rejection:
    if not isinstance(guard_facts, GuardFacts):
        return Rejection(reason_code="invalid_command", message="guard_facts must be GuardFacts")
    if not _is_strict_int(guard_facts.current_owner_epoch) or guard_facts.current_owner_epoch < 0:
        return Rejection(reason_code="invalid_command", message="current_owner_epoch must be non-negative int")
    if not _is_strict_int(guard_facts.in_flight_actions) or guard_facts.in_flight_actions < 0:
        return Rejection(reason_code="invalid_command", message="in_flight_actions must be non-negative int")
    for name, val in (
        ("now_utc", guard_facts.now_utc),
        ("now_monotonic", guard_facts.now_monotonic),
        ("grant_remaining_seconds", guard_facts.grant_remaining_seconds),
        ("session_remaining_seconds", guard_facts.session_remaining_seconds),
    ):
        if val is not None and not _is_finite_number(val):
            return Rejection(
                reason_code="invalid_command",
                message=f"guard_facts.{name} must be finite",
                details={"field": name},
            )
    if guard_facts.visit_work_count is not None and (
        not _is_strict_int(guard_facts.visit_work_count) or guard_facts.visit_work_count < 0
    ):
        return Rejection(reason_code="invalid_command", message="visit_work_count must be non-negative int")
    if not isinstance(guard_facts.side_effect_class, SideEffectClass):
        return Rejection(reason_code="invalid_command", message="invalid side_effect_class")
    permitted = _canonical_id_tuple(
        guard_facts.permitted_work_refs,
        field_name="permitted_work_refs",
        reason_code="invalid_command",
    )
    if isinstance(permitted, Rejection):
        return permitted
    return replace(guard_facts, permitted_work_refs=permitted)


# ---------------------------------------------------------------------------
# 1. validate_spec(raw, capabilities)
# ---------------------------------------------------------------------------


def validate_spec(
    raw: ExecutionSpec | Mapping[str, Any] | None,
    capabilities: SpecCapabilities | Mapping[str, Any] | None = None,
) -> ExecutionSpec | Rejection:
    """実行仕様を検証する。

    raw が None の場合のみ、不在の既定設定として Full (prepare..finalize) を解決する。
    既存の明示設定やレガシーの review 設定は保持し、不在/False の review 設定へ
    不要な確認プロンプトを追加しない。不正・部分欠損の明示入力は修復せず拒否する。
    """
    return _validate_spec_impl(raw, capabilities, enforce_capability_bounds=True)


def _validate_spec_impl(
    raw: ExecutionSpec | Mapping[str, Any] | None,
    capabilities: SpecCapabilities | Mapping[str, Any] | None = None,
    *,
    enforce_capability_bounds: bool = True,
) -> ExecutionSpec | Rejection:
    caps = _validate_capabilities(capabilities)
    if isinstance(caps, Rejection):
        return caps

    if caps.mode not in caps.supported_modes:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="execution contract is not supported for the requested mode",
            details={"mode": caps.mode.value},
        )

    # 全体が不在の既定設定解決のみ既定ルールを補完する。
    if raw is None:
        if EXECUTION_SCHEMA_VERSION not in caps.supported_schema_versions:
            return Rejection(
                reason_code="unsupported_execution_contract",
                message="default execution schema version is unsupported",
                details={"schema_version": EXECUTION_SCHEMA_VERSION},
            )
        if Depth.FULL not in caps.supported_depths:
            return Rejection(
                reason_code="unsupported_execution_contract",
                message="default Full depth is unsupported",
                details={"depth": Depth.FULL.value},
            )
        if Phase.PREPARE not in caps.supported_phases or Phase.FINALIZE not in caps.supported_phases:
            return Rejection(
                reason_code="unsupported_execution_contract",
                message="default phase span is unsupported",
            )
        boundaries = tuple(
            BoundaryRule(
                after=phase,
                action=(
                    BoundaryAction.CONFIRM
                    if phase == Phase.DISCOVER and caps.legacy_crawl_review
                    else BoundaryAction.AUTO
                ),
            )
            for phase in SUPPORTED_BOUNDARY_PHASES
        )
        return ExecutionSpec(
            schema_version=EXECUTION_SCHEMA_VERSION,
            depth=Depth.FULL,
            start_phase=Phase.PREPARE,
            end_phase=Phase.FINALIZE,
            boundaries=boundaries,
            plan_review_required=caps.legacy_plan_review,
        )

    if isinstance(raw, ExecutionSpec):
        raw_map: Mapping[str, Any] = {
            "schema_version": raw.schema_version,
            "depth": raw.depth,
            "start_phase": raw.start_phase,
            "end_phase": raw.end_phase,
            "boundaries": raw.boundaries,
            "plan_review_required": raw.plan_review_required,
        }
    elif isinstance(raw, Mapping):
        raw_map = raw
    else:
        return Rejection(
            reason_code="invalid_spec",
            message="execution spec must be ExecutionSpec, mapping, or None",
        )

    allowed = frozenset({
        "schema_version",
        "depth",
        "start_phase",
        "end_phase",
        "boundaries",
        "plan_review_required",
    })
    extra = _check_unknown_fields(raw_map, allowed)
    if extra:
        return Rejection(
            reason_code="invalid_spec",
            message="unknown fields in execution spec",
            details={"unknown_fields": extra},
        )

    required = ("schema_version", "depth", "start_phase", "end_phase", "boundaries")
    missing = tuple(k for k in required if k not in raw_map)
    if missing:
        return Rejection(
            reason_code="invalid_spec",
            message="missing required fields in execution spec",
            details={"missing_fields": missing},
        )

    schema_version = raw_map["schema_version"]
    if not _is_strict_int(schema_version):
        return Rejection(
            reason_code="invalid_spec",
            message="schema_version must be an integer",
            details={"field": "schema_version"},
        )
    if schema_version not in caps.supported_schema_versions:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="unsupported execution schema version",
            details={"schema_version": schema_version},
        )

    depth = _parse_enum(raw_map["depth"], Depth)
    if depth is None:
        return Rejection(
            reason_code="invalid_spec",
            message="unknown depth value",
            details={"field": "depth"},
        )
    if depth not in caps.supported_depths:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="requested depth is unsupported",
            details={"depth": depth.value},
        )

    start_phase = _parse_enum(raw_map["start_phase"], Phase)
    end_phase = _parse_enum(raw_map["end_phase"], Phase)
    if start_phase is None or end_phase is None:
        return Rejection(
            reason_code="invalid_spec",
            message="unknown start_phase or end_phase",
        )
    if start_phase not in caps.supported_phases or end_phase not in caps.supported_phases:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="requested phase is unsupported",
        )
    if PHASE_INDEX[start_phase] > PHASE_INDEX[end_phase]:
        return Rejection(
            reason_code="invalid_spec",
            message="start_phase cannot follow end_phase",
            details={"start_phase": start_phase.value, "end_phase": end_phase.value},
        )

    raw_boundaries = raw_map["boundaries"]
    if isinstance(raw_boundaries, (str, bytes, Mapping)) or not isinstance(raw_boundaries, Sequence):
        return Rejection(
            reason_code="invalid_spec",
            message="boundaries must be a sequence of boundary rules",
            details={"field": "boundaries"},
        )

    seen_phases: dict[Phase, BoundaryAction] = {}
    for idx, item in enumerate(raw_boundaries):
        if isinstance(item, BoundaryRule):
            after = _parse_enum(item.after, Phase)
            action = _parse_enum(item.action, BoundaryAction)
        elif isinstance(item, Mapping):
            extra_rule = _check_unknown_fields(item, frozenset({"after", "action"}))
            if extra_rule:
                return Rejection(
                    reason_code="invalid_spec",
                    message="unknown fields in boundary rule",
                    details={"index": idx, "unknown_fields": extra_rule},
                )
            if "after" not in item or "action" not in item:
                return Rejection(
                    reason_code="invalid_spec",
                    message="boundary rule requires after and action",
                    details={"index": idx},
                )
            after = _parse_enum(item["after"], Phase)
            action = _parse_enum(item["action"], BoundaryAction)
        else:
            return Rejection(
                reason_code="invalid_spec",
                message="boundary rule must be BoundaryRule or mapping",
                details={"index": idx},
            )
        if after is None or action is None:
            return Rejection(
                reason_code="invalid_spec",
                message="invalid boundary rule phase or action",
                details={"index": idx},
            )
        if after == Phase.FINALIZE:
            return Rejection(
                reason_code="invalid_spec",
                message="finalize has no next target phase and cannot carry a boundary rule",
                details={"after": after.value},
            )
        if after in seen_phases:
            return Rejection(
                reason_code="invalid_spec",
                message="duplicate boundary rule for phase exit",
                details={"after": after.value},
            )
        seen_phases[after] = action

    expected_exit_phases = set(SUPPORTED_BOUNDARY_PHASES)
    if set(seen_phases.keys()) != expected_exit_phases:
        omitted = tuple(p.value for p in SUPPORTED_BOUNDARY_PHASES if p not in seen_phases)
        return Rejection(
            reason_code="invalid_spec",
            message="explicit spec must define exactly one rule per supported phase exit",
            details={"omitted_phases": omitted},
        )

    if "plan_review_required" in raw_map:
        plan_review_val = raw_map["plan_review_required"]
        if not isinstance(plan_review_val, bool):
            return Rejection(
                reason_code="invalid_spec",
                message="plan_review_required must be a boolean",
                details={"field": "plan_review_required"},
            )
        plan_review_required = plan_review_val
    else:
        plan_review_required = caps.legacy_plan_review

    if enforce_capability_bounds and depth in (Depth.QUICK, Depth.ADAPTIVE):
        bounds_check = _validate_depth_bounds(
            caps.depth_bounds, require_llm=caps.llm_evidence_assist
        )
        if isinstance(bounds_check, Rejection):
            return bounds_check

    canonical_boundaries = tuple(
        BoundaryRule(after=phase, action=seen_phases[phase])
        for phase in SUPPORTED_BOUNDARY_PHASES
    )
    return ExecutionSpec(
        schema_version=EXECUTION_SCHEMA_VERSION,
        depth=depth,
        start_phase=start_phase,
        end_phase=end_phase,
        boundaries=canonical_boundaries,
        plan_review_required=plan_review_required,
    )


def resolve_default_spec_preserving_settings(
    explicit_settings: Mapping[str, Any],
    capabilities: SpecCapabilities | Mapping[str, Any] | None = None,
) -> tuple[ExecutionSpec, Mapping[str, Any]] | Rejection:
    """不在の実行仕様を Full 既定へ解決しつつ、既存の明示設定を無変更のまま返す。"""
    if not isinstance(explicit_settings, Mapping):
        return Rejection(reason_code="invalid_spec", message="explicit_settings must be a mapping")
    if _contains_nonfinite(explicit_settings):
        return Rejection(reason_code="invalid_spec", message="non-finite numeric value in explicit_settings")
    spec = validate_spec(None, capabilities)
    if isinstance(spec, Rejection):
        return spec
    return spec, _freeze_value(explicit_settings)


# ---------------------------------------------------------------------------
# 2. validate_start_intent(raw, capabilities=None)
# ---------------------------------------------------------------------------


def validate_start_intent(
    raw: StartIntent | Mapping[str, Any],
    capabilities: SpecCapabilities | Mapping[str, Any] | None = None,
) -> StartIntent | Rejection:
    """開始・チェックポイント再開・フェーズ再実行インテントの型と相互整合性を検証する。"""
    return _validate_start_intent_impl(raw, capabilities, enforce_capability_bounds=True)


def _validate_start_intent_impl(
    raw: StartIntent | Mapping[str, Any],
    capabilities: SpecCapabilities | Mapping[str, Any] | None = None,
    *,
    enforce_capability_bounds: bool = True,
) -> StartIntent | Rejection:
    if isinstance(raw, StartIntent):
        raw_map: Mapping[str, Any] = {
            "command_id": raw.command_id,
            "kind": raw.kind,
            "execution": raw.execution,
            "source": raw.source,
            "rerun_phase": raw.rerun_phase,
            "config": raw.config,
        }
    elif isinstance(raw, Mapping):
        raw_map = raw
    else:
        return Rejection(
            reason_code="invalid_start_intent",
            message="start intent must be StartIntent or mapping",
        )

    allowed = frozenset({"command_id", "kind", "execution", "source", "rerun_phase", "config"})
    extra = _check_unknown_fields(raw_map, allowed)
    if extra:
        return Rejection(
            reason_code="invalid_start_intent",
            message="unknown fields in start intent",
            details={"unknown_fields": extra},
        )

    for req in ("command_id", "kind", "config"):
        if req not in raw_map:
            return Rejection(
                reason_code="invalid_start_intent",
                message=f"missing required field: {req}",
                details={"field": req},
            )

    command_id = raw_map["command_id"]
    if not _is_valid_opaque_id(command_id):
        return Rejection(
            reason_code="invalid_start_intent",
            message="command_id must be a valid opaque ID",
            details={"field": "command_id"},
        )

    kind = _parse_enum(raw_map["kind"], StartIntentKind)
    if kind is None:
        return Rejection(
            reason_code="invalid_start_intent",
            message="unknown start intent kind",
            details={"field": "kind"},
        )

    raw_config = raw_map["config"]
    if not isinstance(raw_config, Mapping):
        return Rejection(
            reason_code="invalid_start_intent",
            message="config must be a mapping",
            details={"field": "config"},
        )
    if _contains_nonfinite(raw_config):
        return Rejection(
            reason_code="invalid_start_intent",
            message="config contains non-finite numeric values",
            details={"field": "config"},
        )

    raw_execution = raw_map.get("execution")
    validated_spec = _validate_spec_impl(
        raw_execution, capabilities, enforce_capability_bounds=enforce_capability_bounds
    )
    if isinstance(validated_spec, Rejection):
        return validated_spec

    raw_source = raw_map.get("source")
    source_ref: SourceRef | None = None
    if raw_source is not None:
        parsed_source = _validate_source_ref(raw_source)
        if isinstance(parsed_source, Rejection):
            return parsed_source
        source_ref = parsed_source

    raw_rerun_phase = raw_map.get("rerun_phase")
    rerun_phase: Phase | None = None
    if raw_rerun_phase is not None:
        parsed_phase = _parse_enum(raw_rerun_phase, Phase)
        if parsed_phase is None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="unknown rerun_phase",
                details={"field": "rerun_phase"},
            )
        rerun_phase = parsed_phase

    # インテント種別ごとの厳格な相互制約。
    if kind == StartIntentKind.START:
        if source_ref is not None or rerun_phase is not None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="start intent permits neither source nor rerun_phase",
            )
    elif kind == StartIntentKind.CHECKPOINT_RESUME:
        if source_ref is None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="checkpoint_resume requires source",
                details={"field": "source"},
            )
        if rerun_phase is not None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="checkpoint_resume does not permit rerun_phase",
                details={"field": "rerun_phase"},
            )
    elif kind == StartIntentKind.PHASE_RERUN:
        if source_ref is None or rerun_phase is None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="phase_rerun requires both source and rerun_phase",
            )
        if (
            validated_spec.start_phase != rerun_phase
            or validated_spec.end_phase != rerun_phase
        ):
            return Rejection(
                reason_code="invalid_start_intent",
                message="phase_rerun requires execution.start_phase == execution.end_phase == rerun_phase",
                details={
                    "rerun_phase": rerun_phase.value,
                    "start_phase": validated_spec.start_phase.value,
                    "end_phase": validated_spec.end_phase.value,
                },
            )

    return StartIntent(
        command_id=command_id,
        kind=kind,
        execution=validated_spec,
        source=source_ref,
        rerun_phase=rerun_phase,
        config=raw_config,
    )


# ---------------------------------------------------------------------------
# 3. evaluate_source_eligibility(intent, evidence_facts, latest_head_facts)
# ---------------------------------------------------------------------------


_DONE_STATUS_ALIASES = frozenset({"done", "completed"})
_ACTIVE_STATUS_ALIASES = frozenset({"running", "scanning", "stopping", "queued", "waiting_for_human", "waiting_for_agent"})
_ELIGIBLE_NON_DONE_STATUSES = frozenset({"partial", "incomplete", "failed", "canceled", "aborted", "stopped", "paused"})


def _normalize_source_status(raw_status: str) -> str:
    return raw_status.strip().lower()


def _validate_ancestor_chain(
    chain: tuple[SourceRef, ...],
    latest_head: SourceRef,
) -> Rejection | None:
    if not chain:
        return None
    seen: set[tuple[str, str, int]] = set()
    for ref in chain:
        checked = _validate_source_ref(ref)
        if isinstance(checked, Rejection):
            return Rejection(
                reason_code="lineage_head_unreconciled",
                message="malformed reference in lineage ancestor chain",
            )
        key = (ref.scan_id, ref.run_id, ref.revision)
        if key in seen:
            return Rejection(
                reason_code="lineage_head_unreconciled",
                message="duplicate entry detected in lineage ancestor chain",
            )
        seen.add(key)
    if chain[-1] != latest_head:
        return Rejection(
            reason_code="lineage_head_unreconciled",
            message="ancestor chain tail does not match latest_head",
        )
    return None


def evaluate_source_eligibility(
    intent: StartIntent | Mapping[str, Any],
    evidence_facts: SourceEvidenceFacts | None,
    latest_head_facts: LineageHeadFacts | None,
) -> SourceEligibilityResult | Rejection:
    """インテント種別と最新実行可能ヘッド事実に基づきソース適格性を純粋評価する。

    - 重複コマンド検索は鮮度・done・リビジョン拒否より先に実行する。
    - checkpoint_resume は最新実行可能ヘッドと完全一致のみ許可し、done は拒否する。
    - phase_rerun は互換 done および過去証跡を許可しつつ、予算・完了作業・unknown 履歴は
      必ず最新実行可能ヘッドから 1 回だけ継承する。
    """
    validated_intent = _validate_start_intent_impl(
        intent,
        enforce_capability_bounds=not isinstance(intent, StartIntent),
    )
    if isinstance(validated_intent, Rejection):
        return validated_intent

    fingerprint = command_fingerprint(validated_intent)

    # 新規 start インテントはソースを持たず、既存系譜を start として再ラベルできない。
    if validated_intent.kind == StartIntentKind.START:
        if evidence_facts is not None:
            return Rejection(
                reason_code="invalid_start_intent",
                message="start intent cannot attach source evidence facts",
            )
        if latest_head_facts is not None:
            if not isinstance(latest_head_facts, LineageHeadFacts):
                return Rejection(reason_code="invalid_start_intent", message="invalid latest_head_facts")
            existing = latest_head_facts.existing_receipts.get(validated_intent.command_id)
            if existing is not None:
                if existing.request_fingerprint == fingerprint:
                    return SourceEligibilityResult(
                        eligible=True,
                        intent_kind=StartIntentKind.START,
                        evidence_source=None,
                        inherited_head=None,
                        previous_commit=None,
                        inherited_budget=None,
                        completed_work_ids=frozenset(),
                        sent_or_unknown_work_ids=frozenset(),
                        unknown_blocks_auto_replay=False,
                        reused_artifact_refs=(),
                        requires_human_auth_revalidation=False,
                        initial_status=Status.QUEUED,
                        inherited_history_provenance=HistoryProvenance.CANONICAL,
                        is_duplicate_replay=True,
                        duplicate_receipt=existing,
                    )
                return Rejection(
                    reason_code="command_id_conflict",
                    message="command_id already exists with a different request body",
                    details={"command_id": validated_intent.command_id},
                )
            if latest_head_facts.latest_head is not None:
                return Rejection(
                    reason_code="invalid_start_intent",
                    message="cannot relabel an existing lineage continuation as a fresh start",
                )
        return SourceEligibilityResult(
            eligible=True,
            intent_kind=StartIntentKind.START,
            evidence_source=None,
            inherited_head=None,
            previous_commit=None,
            inherited_budget=None,
            completed_work_ids=frozenset(),
            sent_or_unknown_work_ids=frozenset(),
            unknown_blocks_auto_replay=False,
            reused_artifact_refs=(),
            requires_human_auth_revalidation=False,
            initial_status=Status.QUEUED,
            inherited_history_provenance=HistoryProvenance.CANONICAL,
        )

    # source を伴う checkpoint_resume / phase_rerun。
    if evidence_facts is None or not isinstance(evidence_facts, SourceEvidenceFacts):
        return Rejection(
            reason_code="artifact_missing",
            message="source evidence facts are required for resume or rerun",
        )
    if latest_head_facts is None or not isinstance(latest_head_facts, LineageHeadFacts):
        return Rejection(
            reason_code="lineage_head_unreconciled",
            message="latest lineage head facts are required for resume or rerun",
        )

    checked_ev_src = _validate_source_ref(evidence_facts.source)
    if isinstance(checked_ev_src, Rejection):
        return checked_ev_src
    if checked_ev_src != validated_intent.source:
        return Rejection(
            reason_code="identity_mismatch",
            message="evidence_facts.source does not match intent.source",
        )
    if not _is_valid_opaque_id(evidence_facts.lineage_id) or not _is_valid_opaque_id(latest_head_facts.lineage_id):
        return Rejection(
            reason_code="identity_mismatch",
            message="lineage_id must be a valid opaque ID",
        )
    if evidence_facts.lineage_id != latest_head_facts.lineage_id:
        return Rejection(
            reason_code="identity_mismatch",
            message="evidence_facts and latest_head_facts belong to different lineages",
        )

    # 入力事実のネストしたシーケンス・集合・マッピングを境界で正規化・検証する。
    ev_artifacts = _canonical_artifact_tuple(
        evidence_facts.artifact_refs,
        field_name="artifact_refs",
        reason_code="invalid_command",
    )
    if isinstance(ev_artifacts, Rejection):
        return ev_artifacts
    ev_req_kinds_raw = _canonical_tuple(
        evidence_facts.required_artifact_kinds,
        field_name="required_artifact_kinds",
        reason_code="invalid_command",
    )
    if isinstance(ev_req_kinds_raw, Rejection):
        return ev_req_kinds_raw
    for kind_item in ev_req_kinds_raw:
        if not isinstance(kind_item, ArtifactKind):
            return Rejection(
                reason_code="invalid_command",
                message="required_artifact_kinds must contain ArtifactKind values",
                details={"field": "required_artifact_kinds"},
            )
    ev_completed = _canonical_id_frozenset(
        evidence_facts.evidence_completed_work_ids,
        field_name="evidence_completed_work_ids",
        reason_code="invalid_command",
    )
    if isinstance(ev_completed, Rejection):
        return ev_completed
    ev_unknown = _canonical_id_frozenset(
        evidence_facts.evidence_sent_or_unknown_work_ids,
        field_name="evidence_sent_or_unknown_work_ids",
        reason_code="invalid_command",
    )
    if isinstance(ev_unknown, Rejection):
        return ev_unknown

    conflicting_heads = _canonical_source_ref_tuple(
        latest_head_facts.conflicting_heads,
        field_name="conflicting_heads",
        reason_code="lineage_head_unreconciled",
    )
    if isinstance(conflicting_heads, Rejection):
        return conflicting_heads
    ancestor_chain = _canonical_source_ref_tuple(
        latest_head_facts.ancestor_chain,
        field_name="ancestor_chain",
        reason_code="lineage_head_unreconciled",
    )
    if isinstance(ancestor_chain, Rejection):
        return ancestor_chain
    head_completed = _canonical_id_frozenset(
        latest_head_facts.head_completed_work_ids,
        field_name="head_completed_work_ids",
        reason_code="invalid_command",
    )
    if isinstance(head_completed, Rejection):
        return head_completed
    head_unknown = _canonical_id_frozenset(
        latest_head_facts.head_sent_or_unknown_work_ids,
        field_name="head_sent_or_unknown_work_ids",
        reason_code="invalid_command",
    )
    if isinstance(head_unknown, Rejection):
        return head_unknown
    cand_auto_replay = _canonical_id_frozenset(
        latest_head_facts.candidate_auto_replay_work_ids,
        field_name="candidate_auto_replay_work_ids",
        reason_code="invalid_command",
    )
    if isinstance(cand_auto_replay, Rejection):
        return cand_auto_replay
    if not isinstance(latest_head_facts.candidate_estimated_cost, Mapping):
        return Rejection(
            reason_code="invalid_command",
            message="candidate_estimated_cost must be a mapping",
            details={"field": "candidate_estimated_cost"},
        )
    if not isinstance(latest_head_facts.existing_receipts, Mapping):
        return Rejection(
            reason_code="invalid_command",
            message="existing_receipts must be a mapping",
            details={"field": "existing_receipts"},
        )

    # 1. 系譜ヘッドの整合性・分岐検出（不確実・分岐・欠損は常にフェイルクローズ）。
    if (
        not latest_head_facts.reconciled
        or len(conflicting_heads) > 1
        or latest_head_facts.latest_head is None
    ):
        return Rejection(
            reason_code="lineage_head_unreconciled",
            message="lineage executable head is unreconciled, missing, or forked",
            details={
                "unreconciled_reason": latest_head_facts.unreconciled_reason or "unreconciled",
                "conflicting_head_count": len(conflicting_heads),
            },
        )
    checked_head = _validate_source_ref(latest_head_facts.latest_head)
    if isinstance(checked_head, Rejection):
        return Rejection(
            reason_code="lineage_head_unreconciled",
            message="latest_head reference is malformed",
        )
    chain_err = _validate_ancestor_chain(ancestor_chain, checked_head)
    if chain_err is not None:
        return chain_err

    # 2. 重複コマンド検索は鮮度・done・リビジョン拒否より先に実行する。
    existing_receipt = latest_head_facts.existing_receipts.get(validated_intent.command_id)
    if existing_receipt is not None:
        if existing_receipt.request_fingerprint == fingerprint:
            replay_budget: BudgetSnapshot | None = None
            if latest_head_facts.head_budget is not None:
                checked_replay_budget = _validate_budget_snapshot(latest_head_facts.head_budget)
                if isinstance(checked_replay_budget, Rejection):
                    return checked_replay_budget
                replay_budget = checked_replay_budget
            return SourceEligibilityResult(
                eligible=True,
                intent_kind=validated_intent.kind,
                evidence_source=validated_intent.source,
                inherited_head=checked_head,
                previous_commit=checked_head,
                inherited_budget=replay_budget,
                completed_work_ids=head_completed,
                sent_or_unknown_work_ids=head_unknown,
                unknown_blocks_auto_replay=bool(head_unknown),
                reused_artifact_refs=ev_artifacts,
                requires_human_auth_revalidation=False,
                initial_status=Status.QUEUED,
                inherited_history_provenance=latest_head_facts.head_history_provenance,
                is_duplicate_replay=True,
                duplicate_receipt=existing_receipt,
            )
        return Rejection(
            reason_code="command_id_conflict",
            message="command_id already used with a different semantic body",
            details={"command_id": validated_intent.command_id},
        )

    # 3. 同一系譜での競合するアクティブ実行を拒否。
    norm_status = _normalize_source_status(evidence_facts.status)
    norm_head_status = (
        _normalize_source_status(latest_head_facts.latest_head_status)
        if latest_head_facts.latest_head_status is not None
        else ""
    )
    head_interrupted = norm_head_status in _ACTIVE_STATUS_ALIASES
    active = head_interrupted or norm_status in _ACTIVE_STATUS_ALIASES
    if latest_head_facts.active_writer_conflict or (active and not latest_head_facts.writer_absent):
        return Rejection(
            reason_code="lineage_active_conflict",
            message="cannot admit continuation while lineage has an active execution",
        )
    if head_interrupted and latest_head_facts.head_control_kind == ControlCommandKind.CANCEL:
        return Rejection(
            reason_code="terminal_source_not_resumable",
            message="an accepted cancel cannot be continued",
        )
    if norm_status in _ACTIVE_STATUS_ALIASES:  # 書き手のいない中断は、未完の終了として扱う
        norm_status = "incomplete"
    # 答えの出ていない確認は、続きでも確認を求める指定がなければ受けない（勝手に承認しない）。
    conf = latest_head_facts.head_confirmation
    if (conf is not None and conf.decision != ConfirmationDecision.APPROVED
            and (head_interrupted or conf.decision == ConfirmationDecision.PENDING)):
        spec = validated_intent.execution
        if conf.from_phase == conf.to_phase:  # 計画確認は、区切りの指定では代用しない
            asks_again = spec.plan_review_required
        else:
            asks_again = any(r.after == conf.from_phase and r.action != BoundaryAction.AUTO for r in spec.boundaries)
        if not asks_again:
            return Rejection(
                reason_code="approval_required",
                message="an unanswered confirmation cannot be dropped by the continuation",
            )

    # 4. ソース可読性・スキーマ・アダプタ・系譜帰属の検証。
    if not evidence_facts.source_readable:
        return Rejection(
            reason_code="artifact_missing",
            message="requested source snapshot is missing or unreadable",
        )
    if not evidence_facts.schema_compatible:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="requested source schema is incompatible or future version",
        )
    if not evidence_facts.adapter_supported:
        return Rejection(
            reason_code="unsupported_execution_contract",
            message="requested adapter does not support this operation",
        )
    if ancestor_chain:
        if checked_ev_src not in ancestor_chain:
            return Rejection(
                reason_code="lineage_head_unreconciled",
                message="requested source is not on the reconciled lineage ancestor chain",
            )
    elif checked_ev_src != checked_head:
        return Rejection(
            reason_code="lineage_head_unreconciled",
            message="older evidence source requires a verified lineage ancestor chain",
        )

    # 5. インテント種別ごとの鮮度・done 判定。
    if validated_intent.kind == StartIntentKind.CHECKPOINT_RESUME:
        if checked_ev_src != checked_head:
            return Rejection(
                reason_code="stale_executable_source",
                message="ordinary checkpoint_resume must target the exact latest executable head",
                details={"current_head": source_ref_to_dict(checked_head)},
            )
        if norm_status in _DONE_STATUS_ALIASES:
            return Rejection(
                reason_code="source_done",
                message="completed source cannot be resumed via checkpoint_resume; use phase_rerun",
                details={"recommended_intent": StartIntentKind.PHASE_RERUN.value},
            )
        if norm_status not in _ELIGIBLE_NON_DONE_STATUSES:
            return Rejection(
                reason_code="invalid_transition",
                message="source status is not eligible for checkpoint_resume",
                details={"status": evidence_facts.status},
            )
    else:
        # PHASE_RERUN: done および終了済みの partial/failed/canceled/stopped を許可。
        if norm_status not in (_DONE_STATUS_ALIASES | _ELIGIBLE_NON_DONE_STATUSES):
            return Rejection(
                reason_code="invalid_transition",
                message="source status is not eligible for phase_rerun",
                details={"status": evidence_facts.status},
            )

    # 6. スコープ・ポリシー・ターゲット/検査互換性の再検証。
    if not evidence_facts.target_and_checks_compatible or not evidence_facts.scope_current:
        return Rejection(
            reason_code="scope_changed",
            message="target, checks, or scope no longer match current configuration",
        )
    if not evidence_facts.policy_current:
        return Rejection(
            reason_code="approval_required",
            message="current policy revision requires revalidation before continuation",
        )

    # 7. 前提成果物の妥当性検証（欠損・失効・読取不能は実行前に拒否）。
    for art in ev_artifacts:
        if art.validity == ArtifactValidity.UNREADABLE:
            return Rejection(
                reason_code="artifact_missing",
                message="referenced artifact is unreadable",
                details={"artifact_id": art.artifact_id, "kind": art.kind.value},
            )

    target_phase = (
        validated_intent.rerun_phase
        if validated_intent.kind == StartIntentKind.PHASE_RERUN and validated_intent.rerun_phase is not None
        else validated_intent.execution.start_phase
    )
    required_kinds = set(PHASE_REQUIRED_ARTIFACTS[target_phase]) | set(ev_req_kinds_raw)
    artifacts_by_kind: dict[ArtifactKind, list[ArtifactRef]] = {}
    for art in ev_artifacts:
        artifacts_by_kind.setdefault(art.kind, []).append(art)

    for req_kind in sorted(required_kinds, key=lambda k: k.value):
        matching = artifacts_by_kind.get(req_kind, [])
        if not matching:
            return Rejection(
                reason_code="artifact_missing",
                message="required prerequisite artifact is missing",
                details={"artifact_kind": req_kind.value, "phase": target_phase.value},
            )
        if any(a.validity == ArtifactValidity.READY for a in matching):
            continue
        if any(a.validity == ArtifactValidity.STALE for a in matching):
            return Rejection(
                reason_code="artifact_stale",
                message="required prerequisite artifact is stale",
                details={"artifact_kind": req_kind.value, "phase": target_phase.value},
            )
        return Rejection(
            reason_code="artifact_missing",
            message="required prerequisite artifact is unavailable",
            details={"artifact_kind": req_kind.value, "phase": target_phase.value},
        )

    # 8. 最新実行可能ヘッドの予算継承・残余確認（古い evidence_budget は決して会計権限にしない）。
    if evidence_facts.evidence_budget is not None:
        ev_budget_checked = _validate_budget_snapshot(evidence_facts.evidence_budget)
        if isinstance(ev_budget_checked, Rejection):
            return ev_budget_checked
    head_budget: BudgetSnapshot | None = None
    if latest_head_facts.head_budget is not None:
        budget_checked = _validate_budget_snapshot(latest_head_facts.head_budget)
        if isinstance(budget_checked, Rejection):
            return budget_checked
        head_budget = budget_checked
        # 中断した検査は、有限の上限の残りを言えなければ続けない（不明を 0 と数えない）。
        if head_interrupted and any(
                limit is not None and (head_budget.used.get(dim) is None
                                       or (dim in head_budget.reserved and head_budget.reserved[dim] is None))
                for dim, limit in head_budget.limits.items() if dim != "concurrency"):
            return Rejection(reason_code="budget_unknown", message="remaining budget cannot be established")
        # concurrency は使い切る予算ではない。前の書き手の送信中の枠は引き継がない。
        spent = tuple(d for d in head_budget.exhausted_dimensions if d != "concurrency")
        if spent:
            return Rejection(
                reason_code="budget_exhausted",
                message="latest lineage head budget is exhausted",
                details={"exhausted_dimensions": spent},
            )
        for dim in BUDGET_DIMENSIONS:
            if dim == "concurrency":
                continue
            rem = head_budget.remaining_for(dim)
            if rem is not None and rem <= 0:
                return Rejection(
                    reason_code="budget_exhausted",
                    message="latest lineage head has no remaining budget",
                    details={"dimension": dim},
                )
        for dim, cost in latest_head_facts.candidate_estimated_cost.items():
            if dim not in BUDGET_DIMENSIONS:
                return Rejection(
                    reason_code="invalid_command",
                    message="unknown dimension in candidate_estimated_cost",
                    details={"dimension": dim},
                )
            if not _is_finite_number(cost) or cost < 0:
                return Rejection(
                    reason_code="invalid_command",
                    message="candidate_estimated_cost values must be finite non-negative numbers",
                    details={"dimension": dim},
                )
            rem = head_budget.remaining_for(dim)
            if rem is not None and float(cost) > rem:
                return Rejection(
                    reason_code="budget_exhausted",
                    message="candidate estimated cost exceeds latest head remaining budget",
                    details={"dimension": dim, "requested": float(cost), "remaining": rem},
                )

    # 9. 未解決 unknown 作業の自動再送を禁止（証跡ソースがそれより古くても最新ヘッドが勝つ）。
    blocked_auto = cand_auto_replay & head_unknown
    if blocked_auto:
        return Rejection(
            reason_code="unknown_action_outcome",
            message="unresolved unknown work from latest head cannot be automatically replayed",
            details={"work_ids": tuple(sorted(blocked_auto))},
        )

    # 10. 履歴出所の継承（どちらかが legacy_unknown なら不明出所を保持）。
    inherited_provenance = (
        HistoryProvenance.LEGACY_UNKNOWN
        if (
            latest_head_facts.head_history_provenance == HistoryProvenance.LEGACY_UNKNOWN
            or evidence_facts.history_provenance == HistoryProvenance.LEGACY_UNKNOWN
        )
        else HistoryProvenance.CANONICAL
    )

    # 11. 認証再検証の扱い（無認証へ黙って降格しない）。
    if evidence_facts.auth_required and not evidence_facts.auth_valid:
        if not evidence_facts.allow_waiting_for_auth_revalidation:
            return Rejection(
                reason_code="auth_revalidation_required",
                message="authentication context must be revalidated before continuation",
            )
        return SourceEligibilityResult(
            eligible=True,
            intent_kind=validated_intent.kind,
            evidence_source=checked_ev_src,
            inherited_head=checked_head,
            previous_commit=checked_head,
            inherited_budget=head_budget,
            completed_work_ids=head_completed,
            sent_or_unknown_work_ids=head_unknown,
            unknown_blocks_auto_replay=bool(head_unknown),
            reused_artifact_refs=ev_artifacts,
            requires_human_auth_revalidation=True,
            initial_status=Status.WAITING_FOR_HUMAN,
            inherited_history_provenance=inherited_provenance,
            reason_code="auth_revalidation_required",
        )

    return SourceEligibilityResult(
        eligible=True,
        intent_kind=validated_intent.kind,
        evidence_source=checked_ev_src,
        inherited_head=checked_head,
        previous_commit=checked_head,
        inherited_budget=head_budget,
        completed_work_ids=head_completed,
        sent_or_unknown_work_ids=head_unknown,
        unknown_blocks_auto_replay=bool(head_unknown),
        reused_artifact_refs=ev_artifacts,
        requires_human_auth_revalidation=False,
        initial_status=Status.QUEUED,
        inherited_history_provenance=inherited_provenance,
    )


# ---------------------------------------------------------------------------
# 4. reduce_command(state, command, guard_facts)
# ---------------------------------------------------------------------------


def _parse_control_or_plan_command(
    raw: Any,
) -> (
    ControlCommand
    | BoundaryPlanUpdate
    | ContinueWithDepthCommand
    | BoundaryReachedCommand
    | OpenPlanConfirmationCommand
    | ExpireConfirmationCommand
    | CloseToFinalizeCommand
    | CompleteFinalizeCommand
    | Rejection
):
    if isinstance(
        raw,
        (
            ControlCommand,
            BoundaryPlanUpdate,
            ContinueWithDepthCommand,
            BoundaryReachedCommand,
            OpenPlanConfirmationCommand,
            ExpireConfirmationCommand,
            CloseToFinalizeCommand,
            CompleteFinalizeCommand,
        ),
    ):
        # インスタンス経由でも厳格な数値・ID 検証を行う。
        if not _is_valid_opaque_id(raw.command_id):
            return Rejection(reason_code="invalid_command", message="invalid command_id")
        ident = _validate_identity(raw.identity)
        if isinstance(ident, Rejection):
            return ident
        if not _is_strict_int(raw.expected_revision) or raw.expected_revision < 0:
            return Rejection(
                reason_code="invalid_command",
                message="expected_revision must be a non-negative integer",
                details={"field": "expected_revision"},
            )
        if isinstance(raw, ControlCommand):
            if not isinstance(raw.kind, ControlCommandKind):
                return Rejection(reason_code="invalid_command", message="invalid ControlCommand kind")
            if raw.kind == ControlCommandKind.CONTINUE_WITH_DEPTH:
                return Rejection("invalid_command", "continue_with_depth requires ContinueWithDepthCommand")
            if raw.phase_visit_id is not None and not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
            if raw.confirmation_id is not None and not _is_valid_opaque_id(raw.confirmation_id):
                return Rejection(reason_code="invalid_command", message="invalid confirmation_id")
            return replace(raw, identity=ident)
        if isinstance(raw, ContinueWithDepthCommand):
            if raw.kind != ControlCommandKind.CONTINUE_WITH_DEPTH:
                return Rejection("invalid_command", "invalid ContinueWithDepthCommand kind")
            if not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection("invalid_command", "invalid phase_visit_id")
            if not _is_strict_int(raw.expected_plan_revision) or raw.expected_plan_revision < 0:
                return Rejection("invalid_command", "expected_plan_revision must be non-negative int",
                                 details={"field": "expected_plan_revision"})
            if not isinstance(raw.target_depth, Depth):
                return Rejection("invalid_command", "target_depth must be a valid Depth",
                                 details={"field": "target_depth"})
            return replace(raw, identity=ident)
        if isinstance(raw, BoundaryPlanUpdate):
            if raw.kind != BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY:
                return Rejection(reason_code="invalid_command", message="invalid BoundaryPlanUpdate kind")
            if not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
            if raw.boundary_action not in (BoundaryAction.STOP, BoundaryAction.CONFIRM):
                return Rejection(
                    reason_code="invalid_command",
                    message="boundary_action must be stop or confirm",
                    details={"field": "boundary_action"},
                )
            if not _is_strict_int(raw.expected_plan_revision) or raw.expected_plan_revision < 0:
                return Rejection(
                    reason_code="invalid_command",
                    message="expected_plan_revision must be a non-negative integer",
                    details={"field": "expected_plan_revision"},
                )
            return replace(raw, identity=ident)
        if isinstance(raw, BoundaryReachedCommand):
            if not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
            if not isinstance(raw.target_phase, Phase):
                return Rejection(reason_code="invalid_command", message="invalid target_phase")
            if not isinstance(raw.visit_outcome, PhaseVisitOutcome):
                return Rejection(reason_code="invalid_command", message="invalid visit_outcome")
            if not _is_non_empty_text(raw.reason_code):
                return Rejection(
                    reason_code="invalid_command",
                    message="closed visit requires a non-empty reason_code",
                )
            consumed = _canonical_artifact_tuple(
                raw.consumed_artifact_refs,
                field_name="consumed_artifact_refs",
                reason_code="invalid_command",
            )
            if isinstance(consumed, Rejection):
                return consumed
            produced = _canonical_artifact_tuple(
                raw.produced_artifact_refs,
                field_name="produced_artifact_refs",
                reason_code="invalid_command",
            )
            if isinstance(produced, Rejection):
                return produced
            for opt_name, opt_val in (
                ("next_visit_id", raw.next_visit_id),
                ("exit_transition_id", raw.exit_transition_id),
                ("enter_transition_id", raw.enter_transition_id),
                ("confirmation_id", raw.confirmation_id),
                ("waiting_transition_id", raw.waiting_transition_id),
            ):
                if opt_val is not None and not _is_valid_opaque_id(opt_val):
                    return Rejection(
                        reason_code="invalid_command",
                        message=f"invalid {opt_name}",
                        details={"field": opt_name},
                    )
            return replace(
                raw,
                identity=ident,
                consumed_artifact_refs=consumed,
                produced_artifact_refs=produced,
            )
        if isinstance(raw, OpenPlanConfirmationCommand):
            if not _is_valid_opaque_id(raw.phase_visit_id) or not _is_valid_opaque_id(raw.confirmation_id):
                return Rejection("invalid_command", "invalid phase_visit_id or confirmation_id")
            if raw.waiting_transition_id is not None and not _is_valid_opaque_id(raw.waiting_transition_id):
                return Rejection("invalid_command", "invalid waiting_transition_id")
            return replace(raw, identity=ident)
        if isinstance(raw, ExpireConfirmationCommand):
            if not _is_valid_opaque_id(raw.confirmation_id):
                return Rejection(reason_code="invalid_command", message="invalid confirmation_id")
            if not _is_valid_opaque_id(raw.transition_id):
                return Rejection(reason_code="invalid_command", message="invalid transition_id")
            if not _is_non_empty_text(raw.reason_code):
                return Rejection(reason_code="invalid_command", message="invalid reason_code")
            return replace(raw, identity=ident)
        if isinstance(raw, CloseToFinalizeCommand):
            if not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
            if not isinstance(raw.exit_outcome, PhaseVisitOutcome):
                return Rejection(reason_code="invalid_command", message="invalid exit_outcome")
            if not _is_non_empty_text(raw.reason_code):
                return Rejection(reason_code="invalid_command", message="reason_code must be non-empty")
            for req_name, req_val in (
                ("next_visit_id", raw.next_visit_id),
                ("exit_transition_id", raw.exit_transition_id),
                ("enter_transition_id", raw.enter_transition_id),
            ):
                if not _is_valid_opaque_id(req_val):
                    return Rejection(
                        reason_code="invalid_command",
                        message=f"invalid {req_name}",
                        details={"field": req_name},
                    )
            consumed = _canonical_artifact_tuple(
                raw.consumed_artifact_refs,
                field_name="consumed_artifact_refs",
                reason_code="invalid_command",
            )
            if isinstance(consumed, Rejection):
                return consumed
            produced = _canonical_artifact_tuple(
                raw.produced_artifact_refs,
                field_name="produced_artifact_refs",
                reason_code="invalid_command",
            )
            if isinstance(produced, Rejection):
                return produced
            pending_ids = _canonical_id_tuple(
                raw.pending_work_ref_ids,
                field_name="pending_work_ref_ids",
                reason_code="invalid_command",
            )
            if isinstance(pending_ids, Rejection):
                return pending_ids
            return replace(
                raw,
                identity=ident,
                consumed_artifact_refs=consumed,
                produced_artifact_refs=produced,
                pending_work_ref_ids=pending_ids,
            )
        if isinstance(raw, CompleteFinalizeCommand):
            if not _is_valid_opaque_id(raw.phase_visit_id):
                return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
            if not _is_valid_opaque_id(raw.exit_transition_id):
                return Rejection(reason_code="invalid_command", message="invalid exit_transition_id")
            if not isinstance(raw.terminal_status, Status):
                return Rejection(reason_code="invalid_command", message="invalid terminal_status")
            if not _is_non_empty_text(raw.reason_code):
                return Rejection(reason_code="invalid_command", message="invalid reason_code")
            produced = _canonical_artifact_tuple(
                raw.produced_artifact_refs,
                field_name="produced_artifact_refs",
                reason_code="invalid_command",
            )
            if isinstance(produced, Rejection):
                return produced
            return replace(raw, identity=ident, produced_artifact_refs=produced)
        return raw

    if not isinstance(raw, Mapping):
        return Rejection(reason_code="invalid_command", message="command must be a typed command or mapping")

    raw_kind = raw.get("kind")
    if raw_kind == BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY.value or raw_kind == BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY:
        allowed = frozenset({
            "command_id",
            "identity",
            "expected_revision",
            "phase_visit_id",
            "kind",
            "boundary_action",
            "expected_plan_revision",
        })
        extra = _check_unknown_fields(raw, allowed)
        if extra:
            return Rejection(
                reason_code="invalid_command",
                message="unknown fields in BoundaryPlanUpdate",
                details={"unknown_fields": extra},
            )
        missing = tuple(k for k in sorted(allowed) if k not in raw)
        if missing:
            return Rejection(
                reason_code="invalid_command",
                message="missing required fields in BoundaryPlanUpdate",
                details={"missing_fields": missing},
            )
        ident = _validate_identity(raw["identity"])
        if isinstance(ident, Rejection):
            return ident
        action = _parse_enum(raw["boundary_action"], BoundaryAction)
        if action not in (BoundaryAction.STOP, BoundaryAction.CONFIRM):
            return Rejection(
                reason_code="invalid_command",
                message="BoundaryPlanUpdate boundary_action must be stop or confirm",
                details={"field": "boundary_action"},
            )
        if not _is_valid_opaque_id(raw["command_id"]) or not _is_valid_opaque_id(raw["phase_visit_id"]):
            return Rejection(reason_code="invalid_command", message="invalid opaque ID in BoundaryPlanUpdate")
        if not _is_strict_int(raw["expected_revision"]) or raw["expected_revision"] < 0:
            return Rejection(reason_code="invalid_command", message="expected_revision must be non-negative int")
        if not _is_strict_int(raw["expected_plan_revision"]) or raw["expected_plan_revision"] < 0:
            return Rejection(reason_code="invalid_command", message="expected_plan_revision must be non-negative int")
        return BoundaryPlanUpdate(
            command_id=raw["command_id"],
            identity=ident,
            expected_revision=raw["expected_revision"],
            phase_visit_id=raw["phase_visit_id"],
            kind=BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
            boundary_action=action,
            expected_plan_revision=raw["expected_plan_revision"],
        )

    parsed_ctrl_kind = _parse_enum(raw_kind, ControlCommandKind)
    if parsed_ctrl_kind is None:
        return Rejection(
            reason_code="invalid_command",
            message="unknown command kind",
            details={"kind": str(raw_kind)},
        )
    if parsed_ctrl_kind == ControlCommandKind.CONTINUE_WITH_DEPTH:
        allowed_depth = frozenset({
            "command_id", "identity", "expected_revision",
            "expected_plan_revision", "phase_visit_id", "target_depth", "kind",
        })
        if extra_depth := _check_unknown_fields(raw, allowed_depth):
            return Rejection("invalid_command", "unknown fields in ContinueWithDepthCommand",
                             details={"unknown_fields": extra_depth})
        if missing_depth := tuple(k for k in sorted(allowed_depth) if k not in raw):
            return Rejection("invalid_command", "missing required fields in ContinueWithDepthCommand",
                             details={"missing_fields": missing_depth})
        ident = _validate_identity(raw["identity"])
        if isinstance(ident, Rejection):
            return ident
        if not _is_valid_opaque_id(raw["command_id"]) or not _is_valid_opaque_id(raw["phase_visit_id"]):
            return Rejection("invalid_command", "invalid opaque ID in ContinueWithDepthCommand")
        if not _is_strict_int(raw["expected_revision"]) or raw["expected_revision"] < 0:
            return Rejection("invalid_command", "expected_revision must be non-negative int")
        if not _is_strict_int(raw["expected_plan_revision"]) or raw["expected_plan_revision"] < 0:
            return Rejection("invalid_command", "expected_plan_revision must be non-negative int")
        target_depth = _parse_enum(raw["target_depth"], Depth)
        if target_depth is None:
            return Rejection("invalid_command", "invalid target_depth in ContinueWithDepthCommand",
                             details={"field": "target_depth"})
        return ContinueWithDepthCommand(
            command_id=raw["command_id"], identity=ident, expected_revision=raw["expected_revision"],
            expected_plan_revision=raw["expected_plan_revision"],
            phase_visit_id=raw["phase_visit_id"], target_depth=target_depth,
        )
    allowed_ctrl = frozenset({
        "command_id",
        "identity",
        "expected_revision",
        "kind",
        "phase_visit_id",
        "confirmation_id",
    })
    extra_ctrl = _check_unknown_fields(raw, allowed_ctrl)
    if extra_ctrl:
        return Rejection(
            reason_code="invalid_command",
            message="unknown fields in ControlCommand",
            details={"unknown_fields": extra_ctrl},
        )
    for req in ("command_id", "identity", "expected_revision", "kind"):
        if req not in raw:
            return Rejection(
                reason_code="invalid_command",
                message=f"missing required field in ControlCommand: {req}",
                details={"field": req},
            )
    ident = _validate_identity(raw["identity"])
    if isinstance(ident, Rejection):
        return ident
    if not _is_valid_opaque_id(raw["command_id"]):
        return Rejection(reason_code="invalid_command", message="invalid command_id")
    if not _is_strict_int(raw["expected_revision"]) or raw["expected_revision"] < 0:
        return Rejection(reason_code="invalid_command", message="expected_revision must be non-negative int")
    visit_id = raw.get("phase_visit_id")
    conf_id = raw.get("confirmation_id")
    if visit_id is not None and not _is_valid_opaque_id(visit_id):
        return Rejection(reason_code="invalid_command", message="invalid phase_visit_id")
    if conf_id is not None and not _is_valid_opaque_id(conf_id):
        return Rejection(reason_code="invalid_command", message="invalid confirmation_id")
    return ControlCommand(
        command_id=raw["command_id"],
        identity=ident,
        expected_revision=raw["expected_revision"],
        kind=parsed_ctrl_kind,
        phase_visit_id=visit_id,
        confirmation_id=conf_id,
    )


# driver が作る内部 command の ID。操作者には使わせないので、保存形式を変えずに receipt を見分けられる。
DRIVER_COMMAND_PREFIXES = (
    "drive-", "record-", "expire-", "confirm-open-", "confirm-plan-", "plan-confirm-open-")
MAX_OPERATOR_RECEIPTS = 256
RESERVED_STOP_RECEIPTS = 16  # 上限の後も停止・取消・拒否に残す枠


def operator_receipts(state) -> list:
    """この実行への操作者の command の receipt。"""
    return [r for cid, r in state.receipts.items()
            if r.identity == state.identity and not cid.startswith(DRIVER_COMMAND_PREFIXES)]


def validate_operator_command(raw: Any):
    """公開操作だけを既存 parser で検証する。driver の内部遷移は受け付けない。"""
    public_kinds = {kind.value for kind in ControlCommandKind} | {
        BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY.value}
    if (not isinstance(raw, Mapping) or not isinstance(raw.get("kind"), str)
            or raw["kind"] not in public_kinds):
        return Rejection("invalid_command", "unknown operator command")
    command = _parse_control_or_plan_command(raw)
    if not isinstance(command, Rejection) and command.command_id.startswith(DRIVER_COMMAND_PREFIXES):
        return Rejection("invalid_command", "reserved command_id")
    if isinstance(command, ControlCommand) and command.kind in (
            ControlCommandKind.CONFIRM_BOUNDARY, ControlCommandKind.REFUSE_BOUNDARY):
        if command.phase_visit_id is None or command.confirmation_id is None:
            return Rejection("invalid_command", "confirmation and visit are required")
    return command


def _find_visit(state: ExecutionState, visit_id: str) -> PhaseVisit | None:
    for visit in state.phase_visits:
        if visit.visit_id == visit_id:
            return visit
    return None


def _is_confirmation_expired_or_invalidated(
    pending: ConfirmationRecord,
    facts: GuardFacts,
) -> bool:
    if facts.restarted or facts.disconnected or facts.clock_uncertain_or_backward:
        return True
    if facts.now_utc is None or facts.now_utc >= pending.expires_at_utc:
        return True
    if pending.monotonic_deadline is not None:
        if facts.now_monotonic is None or facts.now_monotonic >= pending.monotonic_deadline:
            return True
    return False


def _supersede_pending(state, next_rev: int, facts, reason_code: str):
    """停止・取消は未回答の確認を無効にする。待っている driver はこれで起きる。"""
    conf = state.pending_confirmation
    if conf is None or conf.decision != ConfirmationDecision.PENDING:
        return conf, ()
    conf = replace(conf, decision=ConfirmationDecision.SUPERSEDED, decision_revision=next_rev)
    if facts.transition_id is None:
        return conf, ()
    if not _is_valid_opaque_id(facts.transition_id):
        return Rejection(reason_code="invalid_command", message="invalid transition_id")
    return conf, (Transition(
        transition_id=facts.transition_id, identity=state.identity, committed_revision=next_rev,
        from_visit_id=state.phase_visit_id, to_visit_id=None, outcome=TransitionOutcome.SUPERSEDED,
        reason_code=reason_code, boundary_decision_ref=conf.confirmation_id, artifact_refs=()),)


def _make_replay_delta(state: ExecutionState, saved_receipt: Receipt) -> StateDelta:
    return StateDelta(
        expected_revision=state.revision,
        next_revision=state.revision,
        next_plan_revision=state.plan_revision,
        status=state.status,
        reason_code=state.reason_code,
        phase=state.phase,
        phase_visit_id=state.phase_visit_id,
        admission_closed=state.admission_closed,
        control_intent=state.control_intent,
        boundary_plan_update=state.boundary_plan_update,
        pending_confirmation=state.pending_confirmation,
        resume_cursor=state.resume_cursor,
        updated_visits=(),
        appended_transitions=(),
        receipt=saved_receipt,
        is_duplicate_replay=True,
        changed_fields=(),
    )


def reduce_command(
    state: ExecutionState,
    command: (
        ControlCommand
        | BoundaryPlanUpdate
        | ContinueWithDepthCommand
        | BoundaryReachedCommand
        | OpenPlanConfirmationCommand
        | ExpireConfirmationCommand
        | CloseToFinalizeCommand
        | CompleteFinalizeCommand
        | Mapping[str, Any]
    ),
    guard_facts: GuardFacts,
) -> StateDelta | Rejection:
    """現在状態・型付きコマンド・明示ガード事実から不変の StateDelta または Rejection を計算する。"""
    if not isinstance(state, ExecutionState):
        return Rejection(reason_code="invalid_command", message="state must be ExecutionState")
    if not isinstance(state.receipts, Mapping):
        return Rejection(reason_code="invalid_phase_history", message="state.receipts must be a mapping")
    state_work_seq = _canonical_tuple(
        state.work_refs, field_name="work_refs", reason_code="invalid_phase_history"
    )
    if isinstance(state_work_seq, Rejection):
        return state_work_seq
    for w_item in state_work_seq:
        if not isinstance(w_item, WorkRef):
            return Rejection(reason_code="invalid_phase_history", message="state.work_refs must contain WorkRef")
    facts = _validate_guard_facts(guard_facts)
    if isinstance(facts, Rejection):
        return facts

    cmd = _parse_control_or_plan_command(command)
    if isinstance(cmd, Rejection):
        return cmd

    # 1. 実行 ID と所有権エポックの一致確認。
    if cmd.identity != state.identity:
        return Rejection(
            reason_code="identity_mismatch",
            message="command identity does not match current execution state",
        )
    if facts.current_owner_epoch != state.identity.owner_epoch:
        return Rejection(
            reason_code="identity_mismatch",
            message="owner_epoch is stale for this execution",
            details={
                "expected_epoch": state.identity.owner_epoch,
                "actual_epoch": facts.current_owner_epoch,
            },
        )

    # 2. 重複コマンド検索は expected_revision / expected_plan_revision 拒否より先に実行する。
    fingerprint = command_fingerprint(cmd)
    saved_receipt = state.receipts.get(cmd.command_id)
    if saved_receipt is not None:
        if saved_receipt.request_fingerprint == fingerprint:
            return _make_replay_delta(state, saved_receipt)
        return Rejection(
            reason_code="command_id_conflict",
            message="command_id already recorded with a different semantic body",
            details={"command_id": cmd.command_id},
        )

    # 正常終了も同じ区切りを通す。中断・拒否後の cleanup は確認を再要求しない。
    if (isinstance(cmd, CloseToFinalizeCommand) and cmd.exit_outcome == PhaseVisitOutcome.COMPLETED
            and state.status == Status.RUNNING and not state.admission_closed):
        cmd = BoundaryReachedCommand(
            command_id=cmd.command_id, identity=cmd.identity, expected_revision=cmd.expected_revision,
            phase_visit_id=cmd.phase_visit_id, target_phase=Phase.FINALIZE,
            next_visit_id=cmd.next_visit_id, exit_transition_id=cmd.exit_transition_id,
            enter_transition_id=cmd.enter_transition_id, confirmation_id=cmd.command_id,
            visit_outcome=cmd.exit_outcome, reason_code=cmd.reason_code,
            consumed_artifact_refs=cmd.consumed_artifact_refs, produced_artifact_refs=cmd.produced_artifact_refs)

    # 3. 楽観的リビジョン整合チェック。
    reducing_send = (isinstance(cmd, ControlCommand) and cmd.kind in (
        ControlCommandKind.PAUSE, ControlCommandKind.STOP_AT_SAFE_BOUNDARY, ControlCommandKind.CANCEL))
    if cmd.expected_revision != state.revision and not (reducing_send and cmd.expected_revision < state.revision):
        return Rejection(
            reason_code="stale_revision",
            message="expected_revision does not match current state revision",
            details={"expected": cmd.expected_revision, "actual": state.revision},
        )

    # 終端状態は制御コマンドで再変更できない。
    if state.status in TERMINAL_STATUSES:
        return Rejection(
            reason_code="invalid_transition",
            message="terminal execution cannot accept control or lifecycle mutations",
            details={"status": state.status.value},
        )

    next_rev = state.revision + 1
    state_visits = _canonical_tuple(
        state.phase_visits, field_name="phase_visits", reason_code="invalid_phase_history"
    )
    if isinstance(state_visits, Rejection):
        return state_visits
    current_visit = _find_visit(state, state.phase_visit_id)
    if current_visit is None:
        return Rejection(
            reason_code="invalid_phase_history",
            message="current phase_visit_id not found in phase_visits",
        )
    cur_consumed = _canonical_artifact_tuple(
        current_visit.consumed_artifact_refs,
        field_name="consumed_artifact_refs",
        reason_code="invalid_phase_history",
    )
    if isinstance(cur_consumed, Rejection):
        return cur_consumed
    cur_produced = _canonical_artifact_tuple(
        current_visit.produced_artifact_refs,
        field_name="produced_artifact_refs",
        reason_code="invalid_phase_history",
    )
    if isinstance(cur_produced, Rejection):
        return cur_produced
    current_visit = replace(
        current_visit,
        consumed_artifact_refs=cur_consumed,
        produced_artifact_refs=cur_produced,
    )

    # ------------------------------------------------------------------
    # BoundaryPlanUpdate（即時停止ではない永続境界計画更新）
    # ------------------------------------------------------------------
    if isinstance(cmd, BoundaryPlanUpdate):
        if state.phase == Phase.FINALIZE:
            return Rejection(
                reason_code="invalid_transition",
                message="finalize has no next phase boundary to update",
            )
        if cmd.expected_plan_revision != state.plan_revision:
            return Rejection(
                reason_code="stale_revision",
                message="expected_plan_revision does not match current plan_revision",
                details={"expected": cmd.expected_plan_revision, "actual": state.plan_revision},
            )
        if cmd.phase_visit_id != state.phase_visit_id:
            return Rejection(
                reason_code="identity_mismatch",
                message="BoundaryPlanUpdate must bind to the active phase_visit_id",
            )
        if state.control_intent is not None and state.control_intent.kind in (
            ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
            ControlCommandKind.CANCEL,
        ):
            return Rejection(
                reason_code="invalid_transition",
                message="immediate stop or cancel fence already active",
            )
        if state.status not in (Status.RUNNING, Status.QUEUED, Status.PAUSED):
            return Rejection(
                reason_code="invalid_transition",
                message="BoundaryPlanUpdate is not allowed in current status",
                details={"status": state.status.value},
            )
        next_plan_rev = state.plan_revision + 1
        directive = BoundaryPlanDirective(
            command_id=cmd.command_id,
            phase_visit_id=cmd.phase_visit_id,
            kind=cmd.kind,
            boundary_action=cmd.boundary_action,
            plan_revision=next_plan_rev,
            ui_notice="current phase work continues",
        )
        receipt = Receipt(
            command_id=cmd.command_id,
            identity=state.identity,
            admitted_revision=next_rev,
            applied_revision=next_rev,
            state=ReceiptState.APPLIED,
            reason_code=None,
            request_fingerprint=fingerprint,
        )
        # 即時フェンスも stopping も確認プロンプトも立てない。
        return StateDelta(
            expected_revision=state.revision,
            next_revision=next_rev,
            next_plan_revision=next_plan_rev,
            status=state.status,
            reason_code=state.reason_code,
            phase=state.phase,
            phase_visit_id=state.phase_visit_id,
            admission_closed=state.admission_closed,
            control_intent=state.control_intent,
            boundary_plan_update=directive,
            pending_confirmation=state.pending_confirmation,
            resume_cursor=state.resume_cursor,
            updated_visits=(),
            appended_transitions=(),
            receipt=receipt,
            changed_fields=("plan_revision", "boundary_plan_update", "receipts"),
        )

    # ContinueWithDepthCommand（無送信の paused/waiting 状態からの深さ拡張）
    if isinstance(cmd, ContinueWithDepthCommand):
        if state.phase == Phase.FINALIZE:
            return Rejection("invalid_transition", "finalize cannot accept continue_with_depth")
        if cmd.expected_plan_revision != state.plan_revision:
            return Rejection("stale_revision", "expected_plan_revision does not match current plan_revision",
                             details={"expected": cmd.expected_plan_revision, "actual": state.plan_revision})
        if cmd.phase_visit_id != state.phase_visit_id:
            return Rejection("identity_mismatch", "ContinueWithDepthCommand must bind to the active phase_visit_id")
        if state.control_intent is not None and state.control_intent.kind in (
            ControlCommandKind.STOP_AT_SAFE_BOUNDARY, ControlCommandKind.CANCEL,
        ):
            return Rejection("invalid_transition", "immediate stop or cancel fence already active")
        if state.status not in (Status.PAUSED, Status.WAITING_FOR_HUMAN, Status.WAITING_FOR_AGENT):
            return Rejection("invalid_transition", "continue_with_depth requires paused or waiting quiescent status",
                             details={"status": state.status.value})
        if facts.in_flight_actions != 0:
            return Rejection("invalid_transition", "continue_with_depth requires zero in-flight actions",
                             details={"in_flight_actions": facts.in_flight_actions})
        if state.pending_confirmation is not None and state.pending_confirmation.decision != ConfirmationDecision.APPROVED:
            return Rejection("approval_required", "unresolved confirmation cannot be bypassed by continue_with_depth",
                             details={"confirmation_id": state.pending_confirmation.confirmation_id})
        if (state.spec.depth, cmd.target_depth) not in _ALLOWED_DEPTH_CONTINUATIONS:
            return Rejection("invalid_transition", "continue_with_depth only permits quick->adaptive/full or adaptive->full",
                             details={"current_depth": state.spec.depth.value, "target_depth": cmd.target_depth.value})
        if not facts.scope_valid:
            return Rejection("scope_changed", "scope is no longer valid")
        if not facts.session_valid:
            return Rejection("auth_revalidation_required", "session must be revalidated")
        if not facts.grants_valid or not facts.policy_valid or not facts.explicit_approval_covers:
            return Rejection("approval_required", "existing approval envelope does not cover expanded depth")
        if not facts.artifacts_valid or not facts.prerequisites_current:
            return Rejection("artifact_stale", "prerequisite artifacts are stale")
        if not facts.budget_available:
            return Rejection("budget_exhausted", "budget is exhausted")
        if not facts.registered_capability:
            return Rejection("unsupported_execution_contract", "target depth capability is not registered")
        if cmd.target_depth in (Depth.QUICK, Depth.ADAPTIVE) and not facts.depth_bounds_finite_positive:
            return Rejection("invalid_spec", "finite positive depth bounds are required for quick or adaptive depth")
        if facts.transition_id is not None and not _is_valid_opaque_id(facts.transition_id):
            return Rejection("invalid_command", "invalid transition_id")
        transitions = (
            (Transition(transition_id=facts.transition_id, identity=state.identity, committed_revision=next_rev,
                        from_visit_id=state.phase_visit_id, to_visit_id=state.phase_visit_id,
                        outcome=TransitionOutcome.RESUMED, reason_code="continue_with_depth",
                        boundary_decision_ref=None, artifact_refs=()),)
            if facts.transition_id is not None else ()
        )
        receipt = Receipt(command_id=cmd.command_id, identity=state.identity, admitted_revision=next_rev,
                          applied_revision=next_rev, state=ReceiptState.APPLIED, reason_code=None,
                          request_fingerprint=fingerprint)
        return StateDelta(
            expected_revision=state.revision, next_revision=next_rev,
            next_plan_revision=state.plan_revision + 1, status=Status.RUNNING, reason_code=None,
            phase=state.phase, phase_visit_id=state.phase_visit_id, admission_closed=False,
            control_intent=None, boundary_plan_update=state.boundary_plan_update,
            pending_confirmation=state.pending_confirmation, resume_cursor=state.resume_cursor,
            updated_visits=(), appended_transitions=transitions, receipt=receipt,
            changed_fields=("spec", "plan_revision", "status", "reason_code", "admission_closed",
                            "control_intent", "phase_transitions", "receipts"),
            next_spec=replace(state.spec, depth=cmd.target_depth),
        )

    # ------------------------------------------------------------------
    # ControlCommand（即時制御・再開・境界確認/拒否）
    # ------------------------------------------------------------------
    if isinstance(cmd, ControlCommand):
        if cmd.kind in (
            ControlCommandKind.PAUSE,
            ControlCommandKind.RESUME,
            ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
            ControlCommandKind.CANCEL,
        ) and cmd.confirmation_id is not None:
            return Rejection(
                reason_code="invalid_command",
                message="confirmation_id is only permitted for confirm_boundary and refuse_boundary",
            )

        if cmd.kind == ControlCommandKind.PAUSE:
            if state.control_intent is not None and state.control_intent.kind in (
                ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
                ControlCommandKind.CANCEL,
            ):
                return Rejection(
                    reason_code="invalid_transition",
                    message="cannot pause when stop or cancel is already active",
                )
            if (state.pending_confirmation is not None
                    and state.pending_confirmation.decision == ConfirmationDecision.PENDING):
                # 確認待ちの間は送信口が閉じている。pause すると確認に答えられなくなる。
                return Rejection("invalid_transition", "confirmation is waiting for a decision")
            # 冪等な pause（レガシー toggle 禁止: 既に paused なら paused のまま維持）。
            next_status = (
                Status.PAUSED
                if state.status == Status.PAUSED or facts.in_flight_actions == 0
                else Status.STOPPING
            )
            intent_obj = ControlIntent(
                kind=ControlCommandKind.PAUSE,
                requested_revision=next_rev,
                boundary="unit",
                command_id=cmd.command_id,
            )
            pending_ids = tuple(
                w.logical_id
                for w in state.work_refs
                if w.state in (WorkState.PLANNED, WorkState.RUNNING)
            )
            cursor = state.resume_cursor or ResumeCursor(
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                pending_work_ref_ids=pending_ids,
            )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=next_rev if next_status == Status.PAUSED else None,
                state=ReceiptState.APPLIED if next_status == Status.PAUSED else ReceiptState.REQUESTED,
                reason_code=None,
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=next_status,
                reason_code=state.reason_code,
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                admission_closed=True,
                control_intent=intent_obj,
                boundary_plan_update=None,
                pending_confirmation=state.pending_confirmation,
                resume_cursor=cursor,
                updated_visits=(),
                appended_transitions=(),
                receipt=receipt,
                changed_fields=(
                    "status",
                    "admission_closed",
                    "control_intent",
                    "boundary_plan_update",
                    "resume_cursor",
                    "receipts",
                ),
            )

        if cmd.kind == ControlCommandKind.RESUME:
            if state.status != Status.PAUSED:
                return Rejection(
                    reason_code="invalid_transition",
                    message="live resume is only valid from paused status",
                    details={"status": state.status.value},
                )
            if state.pending_confirmation is not None and state.pending_confirmation.decision != ConfirmationDecision.APPROVED:
                return Rejection(
                    reason_code="approval_required",
                    message="pending or unresolved boundary confirmation blocks resume",
                )
            if not facts.scope_valid:
                return Rejection(reason_code="scope_changed", message="scope is no longer valid")
            if not facts.session_valid:
                return Rejection(reason_code="auth_revalidation_required", message="session must be revalidated")
            if not facts.grants_valid or not facts.policy_valid:
                return Rejection(reason_code="approval_required", message="grants or policy require revalidation")
            if not facts.artifacts_valid:
                return Rejection(reason_code="artifact_stale", message="prerequisite artifacts are stale")
            if not facts.budget_available:
                return Rejection(reason_code="budget_exhausted", message="budget is exhausted")

            trans_id = facts.transition_id
            if trans_id is not None and not _is_valid_opaque_id(trans_id):
                return Rejection(reason_code="invalid_command", message="invalid transition_id")
            transitions: tuple[Transition, ...] = ()
            if trans_id is not None:
                transitions = (
                    Transition(
                        transition_id=trans_id,
                        identity=state.identity,
                        committed_revision=next_rev,
                        from_visit_id=state.phase_visit_id,
                        to_visit_id=state.phase_visit_id,
                        outcome=TransitionOutcome.RESUMED,
                        reason_code="operator_resume",
                        boundary_decision_ref=None,
                        artifact_refs=(),
                    ),
                )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=next_rev,
                state=ReceiptState.APPLIED,
                reason_code=None,
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=Status.RUNNING,
                reason_code=None,
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                admission_closed=False,
                control_intent=None,
                boundary_plan_update=state.boundary_plan_update,
                pending_confirmation=state.pending_confirmation,
                resume_cursor=state.resume_cursor,
                updated_visits=(),
                appended_transitions=transitions,
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "admission_closed",
                    "control_intent",
                    "phase_transitions",
                    "receipts",
                ),
            )

        if cmd.kind == ControlCommandKind.STOP_AT_SAFE_BOUNDARY:
            intent_obj = ControlIntent(
                kind=ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
                requested_revision=next_rev,
                boundary="safe_boundary",
                command_id=cmd.command_id,
            )
            superseded = _supersede_pending(state, next_rev, facts, "operator_stop")
            if isinstance(superseded, Rejection):
                return superseded
            next_conf, appended_trans = superseded
            pending_ids = tuple(
                w.logical_id
                for w in state.work_refs
                if w.state in (WorkState.PLANNED, WorkState.RUNNING)
            )
            cursor = ResumeCursor(
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                pending_work_ref_ids=pending_ids,
            )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=None,
                state=ReceiptState.REQUESTED,
                reason_code=None,
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=Status.STOPPING,
                reason_code="stop_at_safe_boundary",
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                admission_closed=True,
                control_intent=intent_obj,
                boundary_plan_update=None,
                pending_confirmation=next_conf,
                resume_cursor=cursor,
                updated_visits=(),
                appended_transitions=appended_trans,
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "admission_closed",
                    "control_intent",
                    "boundary_plan_update",
                    "pending_confirmation",
                    "resume_cursor",
                    "phase_transitions",
                    "receipts",
                ),
            )

        if cmd.kind == ControlCommandKind.CANCEL:
            intent_obj = ControlIntent(
                kind=ControlCommandKind.CANCEL,
                requested_revision=next_rev,
                boundary="immediate",
                command_id=cmd.command_id,
            )
            superseded = _supersede_pending(state, next_rev, facts, "operator_cancel")
            if isinstance(superseded, Rejection):
                return superseded
            next_conf, appended_trans = superseded
            pending_ids = tuple(
                w.logical_id
                for w in state.work_refs
                if w.state in (WorkState.PLANNED, WorkState.RUNNING)
            )
            cursor = ResumeCursor(
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                pending_work_ref_ids=pending_ids,
            )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=None,
                state=ReceiptState.REQUESTED,
                reason_code=None,
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=Status.STOPPING,
                reason_code="operator_cancel",
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                admission_closed=True,
                control_intent=intent_obj,
                boundary_plan_update=None,
                pending_confirmation=next_conf,
                resume_cursor=cursor,
                updated_visits=(),
                appended_transitions=appended_trans,
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "admission_closed",
                    "control_intent",
                    "boundary_plan_update",
                    "pending_confirmation",
                    "resume_cursor",
                    "phase_transitions",
                    "receipts",
                ),
            )

        if cmd.kind in (ControlCommandKind.CONFIRM_BOUNDARY, ControlCommandKind.REFUSE_BOUNDARY):
            if cmd.confirmation_id is None or cmd.phase_visit_id is None:
                return Rejection(
                    reason_code="invalid_command",
                    message="boundary decision requires both confirmation_id and phase_visit_id",
                )
            pending = state.pending_confirmation
            if pending is None or state.status != Status.WAITING_FOR_HUMAN:
                return Rejection(
                    reason_code="invalid_transition",
                    message="no active human confirmation is waiting",
                )
            if (
                cmd.confirmation_id != pending.confirmation_id
                or cmd.phase_visit_id != pending.phase_visit_id
                or cmd.phase_visit_id != state.phase_visit_id
            ):
                return Rejection(
                    reason_code="identity_mismatch",
                    message="confirmation_id or phase_visit_id does not match pending confirmation",
                )
            if pending.decision == ConfirmationDecision.REFUSED:
                return Rejection(reason_code="approval_refused", message="confirmation was already refused")
            if pending.decision == ConfirmationDecision.EXPIRED:
                return Rejection(reason_code="approval_expired", message="confirmation has expired")
            if pending.decision == ConfirmationDecision.SUPERSEDED:
                return Rejection(
                    reason_code="invalid_transition",
                    message="superseded confirmation cannot be approved or refused",
                )
            if pending.decision != ConfirmationDecision.PENDING:
                return Rejection(reason_code="invalid_transition", message="confirmation is not pending")
            if not _is_non_empty_text(facts.decided_by):
                return Rejection(
                    reason_code="approval_required",
                    message="authenticated operator principal (decided_by) is required",
                )

            if cmd.kind == ControlCommandKind.REFUSE_BOUNDARY:
                refused_conf = replace(
                    pending,
                    decision=ConfirmationDecision.REFUSED,
                    decided_by=facts.decided_by,
                    decision_revision=next_rev,
                )
                trans_list: list[Transition] = []
                if facts.transition_id is not None:
                    if not _is_valid_opaque_id(facts.transition_id):
                        return Rejection(reason_code="invalid_command", message="invalid transition_id")
                    trans_list.append(
                        Transition(
                            transition_id=facts.transition_id,
                            identity=state.identity,
                            committed_revision=next_rev,
                            from_visit_id=state.phase_visit_id,
                            to_visit_id=None,
                            outcome=TransitionOutcome.REFUSED,
                            reason_code="approval_refused",
                            boundary_decision_ref=pending.confirmation_id,
                            artifact_refs=(),
                        )
                    )
                receipt = Receipt(
                    command_id=cmd.command_id,
                    identity=state.identity,
                    admitted_revision=next_rev,
                    applied_revision=next_rev,
                    state=ReceiptState.APPLIED,
                    reason_code="approval_refused",
                    request_fingerprint=fingerprint,
                )
                # 拒否は現在訪問を待機状態のままとし、成功終了を捏造せず全中断もしない。
                return StateDelta(
                    expected_revision=state.revision,
                    next_revision=next_rev,
                    next_plan_revision=state.plan_revision,
                    status=Status.WAITING_FOR_HUMAN,
                    reason_code="approval_refused",
                    phase=state.phase,
                    phase_visit_id=state.phase_visit_id,
                    admission_closed=True,
                    control_intent=state.control_intent,
                    boundary_plan_update=state.boundary_plan_update,
                    pending_confirmation=refused_conf,
                    resume_cursor=state.resume_cursor,
                    updated_visits=(),
                    appended_transitions=tuple(trans_list),
                    receipt=receipt,
                    changed_fields=(
                        "reason_code",
                        "pending_confirmation",
                        "phase_transitions",
                        "receipts",
                    ),
                )

            # CONFIRM_BOUNDARY: 期限切れ・再起動・切断・時計異常は絶対に承認しない。
            if _is_confirmation_expired_or_invalidated(pending, facts):
                return Rejection(
                    reason_code="approval_expired",
                    message="pending confirmation is expired or invalidated by restart/disconnect/clock anomaly",
                )
            if state.plan_revision != pending.plan_revision:
                return Rejection(
                    reason_code="stale_revision",
                    message="plan_revision changed since confirmation was issued",
                )
            if not facts.scope_valid or facts.scope_revision != pending.scope_revision:
                return Rejection(
                    reason_code="scope_changed",
                    message="scope changed since confirmation was issued",
                )
            if not facts.session_valid or facts.auth_context_id != pending.auth_context_id:
                return Rejection(
                    reason_code="auth_revalidation_required",
                    message="auth context changed or expired since confirmation was issued",
                )
            if not facts.grants_valid or not facts.policy_valid or facts.policy_revision != pending.policy_revision:
                return Rejection(
                    reason_code="approval_required",
                    message="policy or grants changed since confirmation was issued",
                )
            if not facts.budget_available:
                return Rejection(reason_code="budget_exhausted", message="budget is exhausted")
            if not can_auto_revisit_phase(state.spec, pending.to_phase):
                return Rejection(
                    reason_code="invalid_transition",
                    message="target phase is outside the selected execution span",
                )

            approved_conf = replace(
                pending,
                decision=ConfirmationDecision.APPROVED,
                decided_by=facts.decided_by,
                decision_revision=next_rev,
            )
            trans_list = []
            if facts.transition_id is not None:
                if not _is_valid_opaque_id(facts.transition_id):
                    return Rejection(reason_code="invalid_command", message="invalid transition_id")
                trans_list.append(
                    Transition(
                        transition_id=facts.transition_id,
                        identity=state.identity,
                        committed_revision=next_rev,
                        from_visit_id=state.phase_visit_id,
                        to_visit_id=facts.next_visit_id,
                        outcome=TransitionOutcome.APPROVED,
                        reason_code="boundary_approved",
                        boundary_decision_ref=pending.confirmation_id,
                        artifact_refs=(),
                    )
                )

            updated_visits: list[PhaseVisit] = []
            next_phase = state.phase
            next_visit_id = state.phase_visit_id
            next_status = Status.WAITING_FOR_HUMAN
            next_admission_closed = True
            next_pending: ConfirmationRecord | None = approved_conf
            next_plan_approval: PlanReviewApproval | None = None
            update_plan_approval = False

            # next_visit_id が与えられた場合は承認・旧訪問終了・新訪問開始を原子的に確定する。
            if facts.next_visit_id is not None:
                if not _is_valid_opaque_id(facts.next_visit_id):
                    return Rejection(reason_code="invalid_command", message="invalid next_visit_id")
                if _find_visit(state, facts.next_visit_id) is not None:
                    return Rejection(reason_code="invalid_phase_history", message="next_visit_id already exists")
                if not (
                    facts.exit_transition_id
                    and facts.enter_transition_id
                    and _is_valid_opaque_id(facts.exit_transition_id)
                    and _is_valid_opaque_id(facts.enter_transition_id)
                ):
                    return Rejection(
                        reason_code="invalid_command",
                        message="atomic boundary transition requires valid exit_transition_id and enter_transition_id",
                    )
                exit_snap = SourceRef(
                    scan_id=state.identity.scan_id,
                    run_id=state.identity.run_id,
                    revision=next_rev,
                    phase_visit_id=current_visit.visit_id,
                )
                closed_visit = replace(
                    current_visit,
                    exited_revision=next_rev,
                    exited_snapshot=exit_snap,
                    outcome=PhaseVisitOutcome.COMPLETED,
                    reason_code="boundary_approved",
                    boundary_decision_ref=pending.confirmation_id,
                )
                enter_snap = SourceRef(
                    scan_id=state.identity.scan_id,
                    run_id=state.identity.run_id,
                    revision=next_rev,
                    phase_visit_id=facts.next_visit_id,
                )
                new_visit = PhaseVisit(
                    visit_id=facts.next_visit_id,
                    identity=state.identity,
                    phase=pending.to_phase,
                    entered_revision=next_rev,
                    exited_revision=None,
                    entered_snapshot=enter_snap,
                    exited_snapshot=None,
                    outcome=PhaseVisitOutcome.ACTIVE,
                    reason_code=None,
                    boundary_decision_ref=pending.confirmation_id,
                    consumed_artifact_refs=(),
                    produced_artifact_refs=(),
                )
                updated_visits.extend((closed_visit, new_visit))
                trans_list.extend((
                    Transition(
                        transition_id=facts.exit_transition_id,
                        identity=state.identity,
                        committed_revision=next_rev,
                        from_visit_id=current_visit.visit_id,
                        to_visit_id=None,
                        outcome=TransitionOutcome.EXITED,
                        reason_code="boundary_approved",
                        boundary_decision_ref=pending.confirmation_id,
                        artifact_refs=(),
                    ),
                    Transition(
                        transition_id=facts.enter_transition_id,
                        identity=state.identity,
                        committed_revision=next_rev,
                        from_visit_id=current_visit.visit_id,
                        to_visit_id=facts.next_visit_id,
                        outcome=TransitionOutcome.ENTERED,
                        reason_code="boundary_approved",
                        boundary_decision_ref=pending.confirmation_id,
                        artifact_refs=(),
                    ),
                ))
                next_phase = pending.to_phase
                next_visit_id = facts.next_visit_id
                next_status = Status.STOPPING if pending.to_phase == Phase.FINALIZE else Status.RUNNING
                next_admission_closed = pending.to_phase == Phase.FINALIZE
                next_pending = None
            elif pending.from_phase == pending.to_phase == state.phase:
                # 同一フェーズ内確認（例: Explore 送信前の計画確認）は承認で送信再開へ戻し、
                # (phase_visit_id, plan_revision, depth) へ承認を永続束縛する。
                next_status = Status.RUNNING
                next_admission_closed = False
                next_pending = None
                updated_visits.append(
                    replace(current_visit, outcome=PhaseVisitOutcome.ACTIVE, reason_code=None)
                )
                if state.phase == Phase.EXPLORE:
                    next_plan_approval = PlanReviewApproval(
                        phase_visit_id=state.phase_visit_id,
                        plan_revision=state.plan_revision,
                        depth=state.spec.depth,
                        confirmation_id=pending.confirmation_id,
                        decided_by=facts.decided_by,
                        decision_revision=next_rev,
                    )
                    update_plan_approval = True

            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=next_rev,
                state=ReceiptState.APPLIED,
                reason_code=None,
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=next_status,
                reason_code=None,
                phase=next_phase,
                phase_visit_id=next_visit_id,
                admission_closed=next_admission_closed,
                control_intent=state.control_intent,
                boundary_plan_update=state.boundary_plan_update,
                pending_confirmation=next_pending,
                resume_cursor=(ResumeCursor(phase=state.phase, phase_visit_id=current_visit.visit_id,
                                           pending_work_ref_ids=tuple(w.logical_id for w in state.work_refs
                                               if w.state in (WorkState.PLANNED, WorkState.RUNNING)))
                               if next_phase == Phase.FINALIZE else state.resume_cursor),
                updated_visits=tuple(updated_visits),
                appended_transitions=tuple(trans_list),
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "phase",
                    "phase_visit_id",
                    "admission_closed",
                    "pending_confirmation",
                    "phase_visits",
                    "phase_transitions",
                    "receipts",
                    *(("plan_review_approval",) if update_plan_approval else ()),
                ),
                next_plan_review_approval=next_plan_approval,
                update_plan_review_approval=update_plan_approval,
            )

    # ------------------------------------------------------------------
    # OpenPlanConfirmationCommand（Explore 送信前確認待ちの開始）
    # ------------------------------------------------------------------
    if isinstance(cmd, OpenPlanConfirmationCommand):
        if state.phase != Phase.EXPLORE:
            return Rejection("invalid_transition", "plan confirmation is only valid during explore phase",
                             details={"phase": state.phase.value})
        if cmd.phase_visit_id != state.phase_visit_id:
            return Rejection("identity_mismatch", "OpenPlanConfirmationCommand must match active phase_visit_id")
        if current_visit.outcome not in OPEN_VISIT_OUTCOMES:
            return Rejection("invalid_transition", "cannot open plan confirmation on a closed visit")
        if state.status != Status.RUNNING or state.admission_closed or state.control_intent is not None:
            return Rejection("invalid_transition", "plan confirmation requires running unfenced state",
                             details={"status": state.status.value})
        if state.pending_confirmation is not None and state.pending_confirmation.decision != ConfirmationDecision.APPROVED:
            return Rejection("invalid_transition", "existing pending, refused, or expired confirmation cannot be overwritten")
        if facts.now_utc is None or not _is_finite_number(facts.now_utc):
            return Rejection("invalid_command", "plan confirmation requires finite now_utc")
        ttl = compute_capped_confirmation_ttl(
            default_seconds=DEFAULT_CONFIRMATION_TIMEOUT_SECONDS,
            grant_remaining_seconds=facts.grant_remaining_seconds,
            session_remaining_seconds=facts.session_remaining_seconds,
        )
        if isinstance(ttl, Rejection):
            return ttl
        conf_record = ConfirmationRecord(
            confirmation_id=cmd.confirmation_id, identity=state.identity,
            phase_visit_id=current_visit.visit_id, from_phase=Phase.EXPLORE, to_phase=Phase.EXPLORE,
            plan_revision=state.plan_revision, policy_revision=facts.policy_revision,
            auth_context_id=facts.auth_context_id, scope_revision=facts.scope_revision,
            permitted_work_refs=facts.permitted_work_refs, budget_revision=facts.budget_revision,
            created_at_utc=float(facts.now_utc), expires_at_utc=float(facts.now_utc) + ttl,
            monotonic_deadline=(float(facts.now_monotonic) + ttl if facts.now_monotonic is not None else None),
            decision=ConfirmationDecision.PENDING,
        )
        waiting_visit = replace(current_visit, outcome=PhaseVisitOutcome.WAITING,
                                reason_code="approval_required", boundary_decision_ref=cmd.confirmation_id)
        waiting_trans = (
            (Transition(transition_id=cmd.waiting_transition_id, identity=state.identity,
                        committed_revision=next_rev, from_visit_id=current_visit.visit_id,
                        to_visit_id=None, outcome=TransitionOutcome.WAITING,
                        reason_code="approval_required", boundary_decision_ref=cmd.confirmation_id,
                        artifact_refs=()),)
            if cmd.waiting_transition_id is not None else ()
        )
        receipt = Receipt(command_id=cmd.command_id, identity=state.identity, admitted_revision=next_rev,
                          applied_revision=next_rev, state=ReceiptState.APPLIED,
                          reason_code="approval_required", request_fingerprint=fingerprint)
        return StateDelta(
            expected_revision=state.revision, next_revision=next_rev, next_plan_revision=state.plan_revision,
            status=Status.WAITING_FOR_HUMAN, reason_code="approval_required",
            phase=state.phase, phase_visit_id=state.phase_visit_id, admission_closed=True,
            control_intent=state.control_intent, boundary_plan_update=state.boundary_plan_update,
            pending_confirmation=conf_record, resume_cursor=state.resume_cursor,
            updated_visits=(waiting_visit,), appended_transitions=waiting_trans, receipt=receipt,
            changed_fields=("status", "reason_code", "admission_closed", "pending_confirmation",
                            "phase_visits", "phase_transitions", "receipts"),
        )

    # ------------------------------------------------------------------
    # BoundaryReachedCommand（フェーズ出口到達時の境界評価と原子的遷移）
    # ------------------------------------------------------------------
    if isinstance(cmd, BoundaryReachedCommand):
        if state.phase == Phase.FINALIZE:
            return Rejection(
                reason_code="invalid_transition",
                message="finalize has no next phase; use CompleteFinalizeCommand",
            )
        if cmd.phase_visit_id != state.phase_visit_id:
            return Rejection(
                reason_code="identity_mismatch",
                message="BoundaryReachedCommand must match active phase_visit_id",
            )
        if current_visit.outcome not in OPEN_VISIT_OUTCOMES:
            return Rejection(
                reason_code="invalid_transition",
                message="cannot exit an already closed phase visit",
            )
        if cmd.visit_outcome not in CLOSED_VISIT_OUTCOMES:
            return Rejection(
                reason_code="invalid_transition",
                message="BoundaryReachedCommand requires a closed visit_outcome",
            )
        if not _is_non_empty_text(cmd.reason_code):
            return Rejection(
                reason_code="invalid_command",
                message="closed visit requires a non-empty reason_code",
            )
        for art in cmd.consumed_artifact_refs + cmd.produced_artifact_refs:
            art_err = _validate_artifact_ref(art)
            if isinstance(art_err, Rejection):
                return art_err

        # 空の作業一覧だけでは完了・スキップの根拠にしない。
        if (
            facts.visit_work_count == 0
            and cmd.visit_outcome in (PhaseVisitOutcome.COMPLETED, PhaseVisitOutcome.SKIPPED)
            and not _is_non_empty_text(facts.empty_work_explicit_reason)
        ):
            return Rejection(
                reason_code="invalid_transition",
                message="empty work list cannot justify completed or skipped without explicit guard reason",
            )

        # 遷移辺の合法性確認。
        if cmd.target_phase != Phase.FINALIZE:
            if (state.phase, cmd.target_phase) not in LEGAL_NON_FINALIZE_EDGES:
                return Rejection(
                    reason_code="invalid_transition",
                    message="illegal phase transition edge",
                    details={"from_phase": state.phase.value, "to_phase": cmd.target_phase.value},
                )
            if not can_auto_revisit_phase(state.spec, cmd.target_phase):
                return Rejection(
                    reason_code="invalid_transition",
                    message="target phase is outside the selected execution span",
                    details={
                        "target_phase": cmd.target_phase.value,
                        "start_phase": state.spec.start_phase.value,
                        "end_phase": state.spec.end_phase.value,
                    },
                )
            if (state.phase, cmd.target_phase) in REVISIT_EDGES and not facts.revisit_budget_available:
                return Rejection(
                    reason_code="budget_exhausted",
                    message="revisit budget exhausted",
                )

        # 有効な境界アクションを決定（現在訪問へ束縛された BoundaryPlanUpdate が最優先）。
        planned_end_reached = state.phase == state.spec.end_phase
        bound_update = (
            state.boundary_plan_update
            if state.boundary_plan_update is not None
            and state.boundary_plan_update.phase_visit_id == state.phase_visit_id
            else None
        )
        if bound_update is not None:
            effective_action = bound_update.boundary_action
        elif planned_end_reached and state.spec.boundary_for(state.phase) != BoundaryAction.CONFIRM:
            effective_action = BoundaryAction.STOP
        else:
            effective_action = state.spec.boundary_for(state.phase) or BoundaryAction.AUTO

        # STOP 境界または planned end_phase 到達: 次フェーズへの進行を禁止し Finalize へ落とす。
        if effective_action == BoundaryAction.STOP:
            if cmd.target_phase != Phase.FINALIZE:
                return Rejection(
                    reason_code="planned_boundary_stop",
                    message="stop boundary blocks admission to the next non-finalize phase",
                    details={"blocked_target_phase": cmd.target_phase.value},
                )
            if not (
                cmd.next_visit_id
                and cmd.exit_transition_id
                and cmd.enter_transition_id
                and _is_valid_opaque_id(cmd.next_visit_id)
                and _is_valid_opaque_id(cmd.exit_transition_id)
                and _is_valid_opaque_id(cmd.enter_transition_id)
            ):
                return Rejection(
                    reason_code="invalid_command",
                    message="stop boundary transition to finalize requires valid visit and transition IDs",
                )
            if _find_visit(state, cmd.next_visit_id) is not None:
                return Rejection(reason_code="invalid_phase_history", message="next_visit_id already exists")

            exit_snap = SourceRef(
                scan_id=state.identity.scan_id,
                run_id=state.identity.run_id,
                revision=next_rev,
                phase_visit_id=current_visit.visit_id,
            )
            closed_visit = replace(
                current_visit,
                exited_revision=next_rev,
                exited_snapshot=exit_snap,
                outcome=cmd.visit_outcome,
                reason_code=cmd.reason_code,
                boundary_decision_ref=bound_update.command_id if bound_update else None,
                consumed_artifact_refs=cmd.consumed_artifact_refs,
                produced_artifact_refs=cmd.produced_artifact_refs,
            )
            enter_snap = SourceRef(
                scan_id=state.identity.scan_id,
                run_id=state.identity.run_id,
                revision=next_rev,
                phase_visit_id=cmd.next_visit_id,
            )
            finalize_visit = PhaseVisit(
                visit_id=cmd.next_visit_id,
                identity=state.identity,
                phase=Phase.FINALIZE,
                entered_revision=next_rev,
                exited_revision=None,
                entered_snapshot=enter_snap,
                exited_snapshot=None,
                outcome=PhaseVisitOutcome.ACTIVE,
                reason_code=None,
                boundary_decision_ref=bound_update.command_id if bound_update else None,
                consumed_artifact_refs=cmd.produced_artifact_refs,
                produced_artifact_refs=(),
            )
            transitions = (
                Transition(
                    transition_id=cmd.exit_transition_id,
                    identity=state.identity,
                    committed_revision=next_rev,
                    from_visit_id=current_visit.visit_id,
                    to_visit_id=None,
                    outcome=TransitionOutcome.EXITED,
                    reason_code=cmd.reason_code,
                    boundary_decision_ref=bound_update.command_id if bound_update else None,
                    artifact_refs=cmd.produced_artifact_refs,
                ),
                Transition(
                    transition_id=cmd.enter_transition_id,
                    identity=state.identity,
                    committed_revision=next_rev,
                    from_visit_id=current_visit.visit_id,
                    to_visit_id=cmd.next_visit_id,
                    outcome=TransitionOutcome.ENTERED,
                    reason_code="planned_boundary_stop",
                    boundary_decision_ref=bound_update.command_id if bound_update else None,
                    artifact_refs=cmd.produced_artifact_refs,
                ),
            )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=next_rev,
                state=ReceiptState.APPLIED,
                reason_code="planned_boundary_stop",
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=Status.STOPPING,
                reason_code="planned_boundary_stop",
                phase=Phase.FINALIZE,
                phase_visit_id=cmd.next_visit_id,
                admission_closed=True,
                control_intent=state.control_intent,
                boundary_plan_update=None,
                pending_confirmation=None,
                resume_cursor=ResumeCursor(
                    phase=state.phase,
                    phase_visit_id=current_visit.visit_id,
                    pending_work_ref_ids=tuple(
                        w.logical_id
                        for w in state.work_refs
                        if w.state in (WorkState.PLANNED, WorkState.RUNNING)
                    ),
                ),
                updated_visits=(closed_visit, finalize_visit),
                appended_transitions=transitions,
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "phase",
                    "phase_visit_id",
                    "admission_closed",
                    "boundary_plan_update",
                    "resume_cursor",
                    "phase_visits",
                    "phase_transitions",
                    "receipts",
                ),
            )

        # CONFIRM 境界到達: ここで初めて上限 600 秒の確認プロンプトを生成する。
        if effective_action == BoundaryAction.CONFIRM:
            if (
                state.pending_confirmation is not None
                and state.pending_confirmation.decision != ConfirmationDecision.APPROVED
            ):
                return Rejection(
                    reason_code="invalid_transition",
                    message="existing pending, refused, or expired confirmation cannot be overwritten",
                )
            if not cmd.confirmation_id or not _is_valid_opaque_id(cmd.confirmation_id):
                return Rejection(
                    reason_code="invalid_command",
                    message="confirmation boundary requires a valid confirmation_id",
                )
            if facts.now_utc is None or not _is_finite_number(facts.now_utc):
                return Rejection(
                    reason_code="invalid_command",
                    message="confirmation boundary requires finite now_utc",
                )
            ttl = compute_capped_confirmation_ttl(
                default_seconds=DEFAULT_CONFIRMATION_TIMEOUT_SECONDS,
                grant_remaining_seconds=facts.grant_remaining_seconds,
                session_remaining_seconds=facts.session_remaining_seconds,
            )
            if isinstance(ttl, Rejection):
                return ttl
            monotonic_deadline = (
                float(facts.now_monotonic) + ttl
                if facts.now_monotonic is not None
                else None
            )
            conf_record = ConfirmationRecord(
                confirmation_id=cmd.confirmation_id,
                identity=state.identity,
                phase_visit_id=current_visit.visit_id,
                from_phase=state.phase,
                to_phase=cmd.target_phase,
                plan_revision=state.plan_revision,
                policy_revision=facts.policy_revision,
                auth_context_id=facts.auth_context_id,
                scope_revision=facts.scope_revision,
                permitted_work_refs=facts.permitted_work_refs,
                budget_revision=facts.budget_revision,
                created_at_utc=float(facts.now_utc),
                expires_at_utc=float(facts.now_utc) + ttl,
                monotonic_deadline=monotonic_deadline,
                decision=ConfirmationDecision.PENDING,
            )
            waiting_visit = replace(
                current_visit,
                outcome=PhaseVisitOutcome.WAITING,
                reason_code="approval_required",
                boundary_decision_ref=cmd.confirmation_id,
                consumed_artifact_refs=cmd.consumed_artifact_refs,
                produced_artifact_refs=cmd.produced_artifact_refs,
            )
            waiting_transitions: tuple[Transition, ...] = ()
            if cmd.waiting_transition_id is not None:
                if not _is_valid_opaque_id(cmd.waiting_transition_id):
                    return Rejection(reason_code="invalid_command", message="invalid waiting_transition_id")
                waiting_transitions = (
                    Transition(
                        transition_id=cmd.waiting_transition_id,
                        identity=state.identity,
                        committed_revision=next_rev,
                        from_visit_id=current_visit.visit_id,
                        to_visit_id=None,
                        outcome=TransitionOutcome.WAITING,
                        reason_code="approval_required",
                        boundary_decision_ref=cmd.confirmation_id,
                        artifact_refs=cmd.produced_artifact_refs,
                    ),
                )
            receipt = Receipt(
                command_id=cmd.command_id,
                identity=state.identity,
                admitted_revision=next_rev,
                applied_revision=next_rev,
                state=ReceiptState.APPLIED,
                reason_code="approval_required",
                request_fingerprint=fingerprint,
            )
            return StateDelta(
                expected_revision=state.revision,
                next_revision=next_rev,
                next_plan_revision=state.plan_revision,
                status=Status.WAITING_FOR_HUMAN,
                reason_code="approval_required",
                phase=state.phase,
                phase_visit_id=state.phase_visit_id,
                admission_closed=True,
                control_intent=state.control_intent,
                boundary_plan_update=None,
                pending_confirmation=conf_record,
                resume_cursor=state.resume_cursor,
                updated_visits=(waiting_visit,),
                appended_transitions=waiting_transitions,
                receipt=receipt,
                changed_fields=(
                    "status",
                    "reason_code",
                    "admission_closed",
                    "boundary_plan_update",
                    "pending_confirmation",
                    "phase_visits",
                    "phase_transitions",
                    "receipts",
                ),
            )

        # AUTO 遷移: 即時フェンス・事前承認・plan_review・予算を確認し原子的に終了＋開始。
        if cmd.target_phase != Phase.FINALIZE:
            if state.admission_closed or state.control_intent is not None:
                return Rejection(
                    reason_code="invalid_transition",
                    message="active control fence blocks automatic phase transition",
                )
            if not facts.preapproved_for_auto or not facts.grants_valid or not facts.policy_valid:
                return Rejection(
                    reason_code="approval_required",
                    message="auto transition requires current preapproval and valid grants",
                )
            if state.phase == Phase.EXPLORE and state.spec.plan_review_required and not facts.plan_review_completed:
                return Rejection(
                    reason_code="approval_required",
                    message="required plan review inside Explore cannot be bypassed by auto boundary",
                )
            if not facts.scope_valid:
                return Rejection(reason_code="scope_changed", message="scope is not current")
            if not facts.session_valid:
                return Rejection(reason_code="auth_revalidation_required", message="session revalidation required")
            if not facts.artifacts_valid:
                return Rejection(reason_code="artifact_stale", message="prerequisite artifacts are stale")
            if not facts.budget_available:
                return Rejection(reason_code="budget_exhausted", message="budget is exhausted")

        if not (
            cmd.next_visit_id
            and cmd.exit_transition_id
            and cmd.enter_transition_id
            and _is_valid_opaque_id(cmd.next_visit_id)
            and _is_valid_opaque_id(cmd.exit_transition_id)
            and _is_valid_opaque_id(cmd.enter_transition_id)
        ):
            return Rejection(
                reason_code="invalid_command",
                message="atomic phase transition requires valid next_visit_id, exit_transition_id, and enter_transition_id",
            )
        if _find_visit(state, cmd.next_visit_id) is not None:
            return Rejection(reason_code="invalid_phase_history", message="next_visit_id already exists")

        exit_snap = SourceRef(
            scan_id=state.identity.scan_id,
            run_id=state.identity.run_id,
            revision=next_rev,
            phase_visit_id=current_visit.visit_id,
        )
        closed_visit = replace(
            current_visit,
            exited_revision=next_rev,
            exited_snapshot=exit_snap,
            outcome=cmd.visit_outcome,
            reason_code=cmd.reason_code,
            consumed_artifact_refs=cmd.consumed_artifact_refs,
            produced_artifact_refs=cmd.produced_artifact_refs,
        )
        enter_snap = SourceRef(
            scan_id=state.identity.scan_id,
            run_id=state.identity.run_id,
            revision=next_rev,
            phase_visit_id=cmd.next_visit_id,
        )
        next_visit = PhaseVisit(
            visit_id=cmd.next_visit_id,
            identity=state.identity,
            phase=cmd.target_phase,
            entered_revision=next_rev,
            exited_revision=None,
            entered_snapshot=enter_snap,
            exited_snapshot=None,
            outcome=PhaseVisitOutcome.ACTIVE,
            reason_code=None,
            boundary_decision_ref=None,
            consumed_artifact_refs=cmd.produced_artifact_refs,
            produced_artifact_refs=(),
        )
        transitions = (
            Transition(
                transition_id=cmd.exit_transition_id,
                identity=state.identity,
                committed_revision=next_rev,
                from_visit_id=current_visit.visit_id,
                to_visit_id=None,
                outcome=TransitionOutcome.EXITED,
                reason_code=cmd.reason_code,
                boundary_decision_ref=None,
                artifact_refs=cmd.produced_artifact_refs,
            ),
            Transition(
                transition_id=cmd.enter_transition_id,
                identity=state.identity,
                committed_revision=next_rev,
                from_visit_id=current_visit.visit_id,
                to_visit_id=cmd.next_visit_id,
                outcome=TransitionOutcome.ENTERED,
                reason_code=cmd.reason_code,
                boundary_decision_ref=None,
                artifact_refs=cmd.produced_artifact_refs,
            ),
        )
        receipt = Receipt(
            command_id=cmd.command_id,
            identity=state.identity,
            admitted_revision=next_rev,
            applied_revision=next_rev,
            state=ReceiptState.APPLIED,
            reason_code=None,
            request_fingerprint=fingerprint,
        )
        return StateDelta(
            expected_revision=state.revision,
            next_revision=next_rev,
            next_plan_revision=state.plan_revision,
            status=Status.STOPPING if cmd.target_phase == Phase.FINALIZE else Status.RUNNING,
            reason_code=None,
            phase=cmd.target_phase,
            phase_visit_id=cmd.next_visit_id,
            admission_closed=False if cmd.target_phase != Phase.FINALIZE else True,
            control_intent=state.control_intent,
            boundary_plan_update=state.boundary_plan_update,
            pending_confirmation=None,
            resume_cursor=(ResumeCursor(phase=state.phase, phase_visit_id=current_visit.visit_id,
                                       pending_work_ref_ids=tuple(w.logical_id for w in state.work_refs
                                           if w.state in (WorkState.PLANNED, WorkState.RUNNING)))
                           if cmd.target_phase == Phase.FINALIZE else state.resume_cursor),
            updated_visits=(closed_visit, next_visit),
            appended_transitions=transitions,
            receipt=receipt,
            changed_fields=(
                "status",
                "reason_code",
                "phase",
                "phase_visit_id",
                "admission_closed",
                "pending_confirmation",
                "phase_visits",
                "phase_transitions",
                "receipts",
            ),
        )

    # ------------------------------------------------------------------
    # ExpireConfirmationCommand（期限切れ・再起動・切断・時計異常のフェイルクローズ）
    # ------------------------------------------------------------------
    if isinstance(cmd, ExpireConfirmationCommand):
        pending = state.pending_confirmation
        if pending is None or pending.confirmation_id != cmd.confirmation_id:
            return Rejection(
                reason_code="identity_mismatch",
                message="no matching pending confirmation to expire",
            )
        if pending.decision != ConfirmationDecision.PENDING:
            return Rejection(
                reason_code="invalid_transition",
                message="confirmation is no longer pending",
            )
        if not _is_valid_opaque_id(cmd.transition_id):
            return Rejection(reason_code="invalid_command", message="invalid transition_id")
        if not _is_confirmation_expired_or_invalidated(pending, facts):
            return Rejection(
                reason_code="invalid_transition",
                message="confirmation has not expired and no invalidation condition holds",
            )
        expired_conf = replace(
            pending,
            decision=ConfirmationDecision.EXPIRED,
            decision_revision=next_rev,
        )
        trans = Transition(
            transition_id=cmd.transition_id,
            identity=state.identity,
            committed_revision=next_rev,
            from_visit_id=state.phase_visit_id,
            to_visit_id=None,
            outcome=TransitionOutcome.EXPIRED,
            reason_code=cmd.reason_code,
            boundary_decision_ref=pending.confirmation_id,
            artifact_refs=(),
        )
        receipt = Receipt(
            command_id=cmd.command_id,
            identity=state.identity,
            admitted_revision=next_rev,
            applied_revision=next_rev,
            state=ReceiptState.APPLIED,
            reason_code=cmd.reason_code,
            request_fingerprint=fingerprint,
        )
        # 期限切れ・再起動・切断は絶対に承認せず、現在訪問を待機・ブロックのまま保持する。
        return StateDelta(
            expected_revision=state.revision,
            next_revision=next_rev,
            next_plan_revision=state.plan_revision,
            status=Status.WAITING_FOR_HUMAN,
            reason_code=cmd.reason_code,
            phase=state.phase,
            phase_visit_id=state.phase_visit_id,
            admission_closed=True,
            control_intent=state.control_intent,
            boundary_plan_update=state.boundary_plan_update,
            pending_confirmation=expired_conf,
            resume_cursor=state.resume_cursor,
            updated_visits=(),
            appended_transitions=(trans,),
            receipt=receipt,
            changed_fields=(
                "status",
                "reason_code",
                "admission_closed",
                "pending_confirmation",
                "phase_transitions",
                "receipts",
            ),
        )

    # ------------------------------------------------------------------
    # CloseToFinalizeCommand（明示的な訪問クローズ＋原子的 Finalize 進入）
    # ------------------------------------------------------------------
    if isinstance(cmd, CloseToFinalizeCommand):
        if state.phase == Phase.FINALIZE:
            return Rejection(
                reason_code="invalid_transition",
                message="already in finalize phase; use CompleteFinalizeCommand",
            )
        if cmd.phase_visit_id != state.phase_visit_id:
            return Rejection(reason_code="identity_mismatch", message="phase_visit_id mismatch")
        if current_visit.outcome not in OPEN_VISIT_OUTCOMES:
            return Rejection(reason_code="invalid_transition", message="visit is already closed")
        if cmd.exit_outcome not in CLOSED_VISIT_OUTCOMES:
            return Rejection(reason_code="invalid_transition", message="exit_outcome must be a closed outcome")
        if not _is_non_empty_text(cmd.reason_code):
            return Rejection(reason_code="invalid_command", message="reason_code must be non-empty")
        if not (
            _is_valid_opaque_id(cmd.next_visit_id)
            and _is_valid_opaque_id(cmd.exit_transition_id)
            and _is_valid_opaque_id(cmd.enter_transition_id)
        ):
            return Rejection(reason_code="invalid_command", message="invalid visit or transition ID")
        if _find_visit(state, cmd.next_visit_id) is not None:
            return Rejection(reason_code="invalid_phase_history", message="next_visit_id already exists")
        for art in cmd.consumed_artifact_refs + cmd.produced_artifact_refs:
            art_err = _validate_artifact_ref(art)
            if isinstance(art_err, Rejection):
                return art_err
        if (
            facts.visit_work_count == 0
            and cmd.exit_outcome in (PhaseVisitOutcome.COMPLETED, PhaseVisitOutcome.SKIPPED)
            and not _is_non_empty_text(facts.empty_work_explicit_reason)
        ):
            return Rejection(
                reason_code="invalid_transition",
                message="empty work list cannot justify completed or skipped without explicit guard reason",
            )

        exit_snap = SourceRef(
            scan_id=state.identity.scan_id,
            run_id=state.identity.run_id,
            revision=next_rev,
            phase_visit_id=current_visit.visit_id,
        )
        closed_visit = replace(
            current_visit,
            exited_revision=next_rev,
            exited_snapshot=exit_snap,
            outcome=cmd.exit_outcome,
            reason_code=cmd.reason_code,
            consumed_artifact_refs=cmd.consumed_artifact_refs,
            produced_artifact_refs=cmd.produced_artifact_refs,
        )
        enter_snap = SourceRef(
            scan_id=state.identity.scan_id,
            run_id=state.identity.run_id,
            revision=next_rev,
            phase_visit_id=cmd.next_visit_id,
        )
        finalize_visit = PhaseVisit(
            visit_id=cmd.next_visit_id,
            identity=state.identity,
            phase=Phase.FINALIZE,
            entered_revision=next_rev,
            exited_revision=None,
            entered_snapshot=enter_snap,
            exited_snapshot=None,
            outcome=PhaseVisitOutcome.ACTIVE,
            reason_code=None,
            boundary_decision_ref=current_visit.boundary_decision_ref,
            consumed_artifact_refs=cmd.produced_artifact_refs,
            produced_artifact_refs=(),
        )
        transitions = (
            Transition(
                transition_id=cmd.exit_transition_id,
                identity=state.identity,
                committed_revision=next_rev,
                from_visit_id=current_visit.visit_id,
                to_visit_id=None,
                outcome=TransitionOutcome.EXITED,
                reason_code=cmd.reason_code,
                boundary_decision_ref=current_visit.boundary_decision_ref,
                artifact_refs=cmd.produced_artifact_refs,
            ),
            Transition(
                transition_id=cmd.enter_transition_id,
                identity=state.identity,
                committed_revision=next_rev,
                from_visit_id=current_visit.visit_id,
                to_visit_id=cmd.next_visit_id,
                outcome=TransitionOutcome.ENTERED,
                reason_code=cmd.reason_code,
                boundary_decision_ref=current_visit.boundary_decision_ref,
                artifact_refs=cmd.produced_artifact_refs,
            ),
        )
        cursor = ResumeCursor(
            phase=current_visit.phase,
            phase_visit_id=current_visit.visit_id,
            pending_work_ref_ids=cmd.pending_work_ref_ids,
        )
        receipt = Receipt(
            command_id=cmd.command_id,
            identity=state.identity,
            admitted_revision=next_rev,
            applied_revision=next_rev,
            state=ReceiptState.APPLIED,
            reason_code=cmd.reason_code,
            request_fingerprint=fingerprint,
        )
        return StateDelta(
            expected_revision=state.revision,
            next_revision=next_rev,
            next_plan_revision=state.plan_revision,
            status=Status.STOPPING,
            reason_code=cmd.reason_code,
            phase=Phase.FINALIZE,
            phase_visit_id=cmd.next_visit_id,
            admission_closed=True,
            control_intent=state.control_intent,
            boundary_plan_update=None,
            pending_confirmation=None,
            resume_cursor=cursor,
            updated_visits=(closed_visit, finalize_visit),
            appended_transitions=transitions,
            receipt=receipt,
            changed_fields=(
                "status",
                "reason_code",
                "phase",
                "phase_visit_id",
                "admission_closed",
                "boundary_plan_update",
                "pending_confirmation",
                "resume_cursor",
                "phase_visits",
                "phase_transitions",
                "receipts",
            ),
        )

    # ------------------------------------------------------------------
    # CompleteFinalizeCommand（ローカル確定と終端状態の確定）
    # ------------------------------------------------------------------
    if isinstance(cmd, CompleteFinalizeCommand):
        if state.phase != Phase.FINALIZE or cmd.phase_visit_id != state.phase_visit_id:
            return Rejection(
                reason_code="invalid_transition",
                message="CompleteFinalizeCommand is only valid on the active Finalize visit",
            )
        if cmd.terminal_status not in TERMINAL_STATUSES:
            return Rejection(
                reason_code="invalid_command",
                message="terminal_status must be a terminal Status",
            )
        if not _is_non_empty_text(cmd.reason_code) or not _is_valid_opaque_id(cmd.exit_transition_id):
            return Rejection(reason_code="invalid_command", message="invalid reason_code or exit_transition_id")
        for art in cmd.produced_artifact_refs:
            art_err = _validate_artifact_ref(art)
            if isinstance(art_err, Rejection):
                return art_err

        if not facts.local_save_succeeded and cmd.terminal_status == Status.COMPLETED:
            return Rejection(
                reason_code="snapshot_write_failed",
                message="failed local snapshot/report save prevents completed status",
            )
        if cmd.terminal_status == Status.COMPLETED and (
            facts.has_required_gaps or not facts.full_coverage_satisfied
        ):
            return Rejection(
                reason_code="invalid_transition",
                message="cannot complete with remaining required coverage gaps",
            )

        visit_outcome_map = {
            Status.COMPLETED: PhaseVisitOutcome.COMPLETED,
            Status.PARTIAL: PhaseVisitOutcome.COMPLETED if facts.local_save_succeeded else PhaseVisitOutcome.PARTIAL,
            Status.CANCELED: PhaseVisitOutcome.CANCELED,
            Status.FAILED: PhaseVisitOutcome.FAILED,
        }
        exit_snap = SourceRef(
            scan_id=state.identity.scan_id,
            run_id=state.identity.run_id,
            revision=next_rev,
            phase_visit_id=current_visit.visit_id,
        )
        closed_visit = replace(
            current_visit,
            exited_revision=next_rev,
            exited_snapshot=exit_snap,
            outcome=visit_outcome_map[cmd.terminal_status],
            reason_code=cmd.reason_code,
            produced_artifact_refs=cmd.produced_artifact_refs,
        )
        trans = Transition(
            transition_id=cmd.exit_transition_id,
            identity=state.identity,
            committed_revision=next_rev,
            from_visit_id=current_visit.visit_id,
            to_visit_id=None,
            outcome=TransitionOutcome.EXITED,
            reason_code=cmd.reason_code,
            boundary_decision_ref=None,
            artifact_refs=cmd.produced_artifact_refs,
        )
        receipt = Receipt(
            command_id=cmd.command_id,
            identity=state.identity,
            admitted_revision=next_rev,
            applied_revision=next_rev,
            state=ReceiptState.APPLIED,
            reason_code=cmd.reason_code,
            request_fingerprint=fingerprint,
        )
        return StateDelta(
            expected_revision=state.revision,
            next_revision=next_rev,
            next_plan_revision=state.plan_revision,
            status=cmd.terminal_status,
            reason_code=cmd.reason_code,
            phase=Phase.FINALIZE,
            phase_visit_id=current_visit.visit_id,
            admission_closed=True,
            control_intent=state.control_intent,
            boundary_plan_update=None,
            pending_confirmation=None,
            resume_cursor=state.resume_cursor,
            updated_visits=(closed_visit,),
            appended_transitions=(trans,),
            receipt=receipt,
            changed_fields=(
                "status",
                "reason_code",
                "admission_closed",
                "boundary_plan_update",
                "pending_confirmation",
                "phase_visits",
                "phase_transitions",
                "receipts",
            ),
        )

    return Rejection(reason_code="invalid_command", message="unsupported command type")


def apply_state_delta(state: ExecutionState, delta: StateDelta) -> ExecutionState:
    """StateDelta を元の ExecutionState を変更せずに適用し、新しい不変状態を返す。"""
    if delta.is_duplicate_replay:
        return state

    visits_by_id: dict[str, PhaseVisit] = {v.visit_id: v for v in state.phase_visits}
    order: list[str] = [v.visit_id for v in state.phase_visits]
    for updated in delta.updated_visits:
        if updated.visit_id not in visits_by_id:
            order.append(updated.visit_id)
        visits_by_id[updated.visit_id] = updated

    merged_visits = tuple(visits_by_id[vid] for vid in order)
    merged_transitions = tuple(state.phase_transitions) + tuple(delta.appended_transitions)
    merged_receipts = dict(state.receipts)
    merged_receipts[delta.receipt.command_id] = delta.receipt

    return replace(
        state,
        spec=(delta.next_spec if delta.next_spec is not None else state.spec),
        revision=delta.next_revision,
        plan_revision=delta.next_plan_revision,
        status=delta.status,
        reason_code=delta.reason_code,
        phase=delta.phase,
        phase_visit_id=delta.phase_visit_id,
        admission_closed=delta.admission_closed,
        control_intent=delta.control_intent,
        boundary_plan_update=delta.boundary_plan_update,
        pending_confirmation=delta.pending_confirmation,
        resume_cursor=delta.resume_cursor,
        phase_visits=merged_visits,
        phase_transitions=merged_transitions,
        receipts=MappingProxyType(merged_receipts),
        plan_review_approval=(
            delta.next_plan_review_approval
            if delta.update_plan_review_approval
            else state.plan_review_approval
        ),
    )


def reconcile_continuation_visits(
    prior_visits: tuple[PhaseVisit, ...],
    prior_transitions: tuple[Transition, ...],
    *,
    successor_identity: ExecutionIdentity,
    successor_revision: int,
    next_phase: Phase,
    next_visit_id: str,
    resumed_transition_id: str,
    enter_transition_id: str,
    closure_outcome: PhaseVisitOutcome = PhaseVisitOutcome.PARTIAL,
    closure_reason_code: str = "interrupted_before_continuation",
    closure_transition_id: str | None = None,
) -> tuple[tuple[PhaseVisit, ...], tuple[Transition, ...]] | Rejection:
    """継続実行のために直前ヘッドの履歴を引き継ぎ、未終了訪問があれば後継スナップショットで閉じる。

    過去の閉じた訪問と元の開始識別子・リビジョンは一切改変せず、後継実行には常に新しい
    visit_id を割り当てる。
    """
    ident = _validate_identity(successor_identity)
    if isinstance(ident, Rejection):
        return ident
    if not _is_strict_int(successor_revision) or successor_revision < 0:
        return Rejection(reason_code="invalid_phase_history", message="successor_revision must be non-negative int")
    if not (
        _is_valid_opaque_id(next_visit_id)
        and _is_valid_opaque_id(resumed_transition_id)
        and _is_valid_opaque_id(enter_transition_id)
    ):
        return Rejection(reason_code="invalid_phase_history", message="invalid continuation visit or transition ID")
    if closure_outcome not in (PhaseVisitOutcome.PARTIAL, PhaseVisitOutcome.BLOCKED):
        return Rejection(
            reason_code="invalid_phase_history",
            message="interrupted visit closure outcome must be partial or blocked",
        )
    if not _is_non_empty_text(closure_reason_code):
        return Rejection(reason_code="invalid_phase_history", message="closure_reason_code must be non-empty")

    prior_visits_seq = _canonical_tuple(
        prior_visits, field_name="prior_visits", reason_code="invalid_phase_history"
    )
    if isinstance(prior_visits_seq, Rejection):
        return prior_visits_seq
    prior_transitions_seq = _canonical_tuple(
        prior_transitions, field_name="prior_transitions", reason_code="invalid_phase_history"
    )
    if isinstance(prior_transitions_seq, Rejection):
        return prior_transitions_seq

    canonical_prior_visits: list[PhaseVisit] = []
    for pv in prior_visits_seq:
        if not isinstance(pv, PhaseVisit):
            return Rejection(reason_code="invalid_phase_history", message="prior_visits must contain PhaseVisit")
        pv_consumed = _canonical_artifact_tuple(
            pv.consumed_artifact_refs,
            field_name="consumed_artifact_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(pv_consumed, Rejection):
            return pv_consumed
        pv_produced = _canonical_artifact_tuple(
            pv.produced_artifact_refs,
            field_name="produced_artifact_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(pv_produced, Rejection):
            return pv_produced
        canonical_prior_visits.append(
            replace(pv, consumed_artifact_refs=pv_consumed, produced_artifact_refs=pv_produced)
        )

    canonical_prior_transitions: list[Transition] = []
    for pt in prior_transitions_seq:
        if not isinstance(pt, Transition):
            return Rejection(
                reason_code="invalid_phase_history", message="prior_transitions must contain Transition"
            )
        pt_arts = _canonical_artifact_tuple(
            pt.artifact_refs, field_name="artifact_refs", reason_code="invalid_phase_history"
        )
        if isinstance(pt_arts, Rejection):
            return pt_arts
        canonical_prior_transitions.append(replace(pt, artifact_refs=pt_arts))

    existing_visit_ids = {v.visit_id for v in canonical_prior_visits}
    if next_visit_id in existing_visit_ids:
        return Rejection(
            reason_code="invalid_phase_history",
            message="continuation must create a fresh visit_id",
            details={"visit_id": next_visit_id},
        )

    open_visits = [v for v in canonical_prior_visits if v.outcome in OPEN_VISIT_OUTCOMES]
    if len(open_visits) > 1:
        return Rejection(
            reason_code="invalid_phase_history",
            message="cannot reconcile continuation with multiple open visits",
        )

    new_visits: list[PhaseVisit] = []
    appended_transitions: list[Transition] = []
    resumed_from_id: str | None = canonical_prior_visits[-1].visit_id if canonical_prior_visits else None

    for visit in canonical_prior_visits:
        if visit.outcome in OPEN_VISIT_OUTCOMES:
            if closure_transition_id is None or not _is_valid_opaque_id(closure_transition_id):
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="closing an interrupted open visit requires a valid closure_transition_id",
                )
            closed_snap = SourceRef(
                scan_id=ident.scan_id,
                run_id=ident.run_id,
                revision=successor_revision,
                phase_visit_id=visit.visit_id,
            )
            closed_visit = replace(
                visit,
                exited_revision=successor_revision,
                exited_snapshot=closed_snap,
                outcome=closure_outcome,
                reason_code=closure_reason_code,
            )
            new_visits.append(closed_visit)
            resumed_from_id = visit.visit_id
            appended_transitions.append(
                Transition(
                    transition_id=closure_transition_id,
                    identity=ident,
                    committed_revision=successor_revision,
                    from_visit_id=visit.visit_id,
                    to_visit_id=None,
                    outcome=TransitionOutcome.EXITED,
                    reason_code=closure_reason_code,
                    boundary_decision_ref=None,
                    artifact_refs=(),
                )
            )
        else:
            # 既に閉じた訪問はそのまま保持し、決して再オープンしない。
            new_visits.append(visit)

    fresh_snap = SourceRef(
        scan_id=ident.scan_id,
        run_id=ident.run_id,
        revision=successor_revision,
        phase_visit_id=next_visit_id,
    )
    fresh_visit = PhaseVisit(
        visit_id=next_visit_id,
        identity=ident,
        phase=next_phase,
        entered_revision=successor_revision,
        exited_revision=None,
        entered_snapshot=fresh_snap,
        exited_snapshot=None,
        outcome=PhaseVisitOutcome.ACTIVE,
        reason_code=None,
        boundary_decision_ref=None,
        consumed_artifact_refs=(),
        produced_artifact_refs=(),
    )
    new_visits.append(fresh_visit)
    appended_transitions.append(
        Transition(
            transition_id=resumed_transition_id,
            identity=ident,
            committed_revision=successor_revision,
            from_visit_id=resumed_from_id,
            to_visit_id=next_visit_id,
            outcome=TransitionOutcome.RESUMED,
            reason_code="continuation_resumed",
            boundary_decision_ref=None,
            artifact_refs=(),
        )
    )
    appended_transitions.append(
        Transition(
            transition_id=enter_transition_id,
            identity=ident,
            committed_revision=successor_revision,
            from_visit_id=resumed_from_id,
            to_visit_id=next_visit_id,
            outcome=TransitionOutcome.ENTERED,
            reason_code="continuation_entered",
            boundary_decision_ref=None,
            artifact_refs=(),
        )
    )
    return tuple(new_visits), tuple(canonical_prior_transitions) + tuple(appended_transitions)


# ---------------------------------------------------------------------------
# 5. validate_phase_history(state, *, predecessor_chain=None)
# ---------------------------------------------------------------------------


def _build_run_order_index(
    state: ExecutionState,
    predecessor_chain: Sequence[SourceRef] | None,
) -> dict[tuple[str, str], int]:
    """前任ヘッド連鎖から (scan_id, run_id) の順序位置を構築する。"""
    order: dict[tuple[str, str], int] = {}
    if predecessor_chain:
        for ref in predecessor_chain:
            key = (ref.scan_id, ref.run_id)
            if key not in order:
                order[key] = len(order)
    else:
        for ref in (state.source, state.inherited_head, state.previous_commit):
            if ref is not None:
                key = (ref.scan_id, ref.run_id)
                if key not in order:
                    order[key] = len(order)
    current_key = (state.identity.scan_id, state.identity.run_id)
    if current_key not in order:
        order[current_key] = len(order)
    return order


def validate_phase_history(
    state: ExecutionState,
    *,
    predecessor_chain: Sequence[SourceRef] | None = None,
) -> PhaseHistorySummary | Rejection:
    """フェーズ訪問・遷移履歴の不変条件を検証し、権威あるサマリ射影を返す。

    - 作業件数や成果物の存在からフェーズ完了を推測しない。
    - canonical 履歴で訪問のないフェーズは never_visited、legacy_unknown は legacy_unknown。
    - 同一実行内では exited_revision >= entered_revision を強制し、
      跨ぎ実行の終了は predecessor_chain による順序で検証する。
    - 過去の完了訪問 (例: D1 completed) が後続の partial 訪問 (D2 partial) を覆い隠さない。
    """
    if not isinstance(state, ExecutionState):
        return Rejection(reason_code="invalid_phase_history", message="state must be ExecutionState")
    ident_err = _validate_identity(state.identity)
    if isinstance(ident_err, Rejection):
        return Rejection(reason_code="invalid_phase_history", message=ident_err.message)
    if not _is_strict_int(state.revision) or state.revision < 0:
        return Rejection(reason_code="invalid_phase_history", message="state.revision must be non-negative int")
    if not _is_strict_int(state.plan_revision) or state.plan_revision < 0:
        return Rejection(reason_code="invalid_phase_history", message="state.plan_revision must be non-negative int")
    if not isinstance(state.phase_history_provenance, HistoryProvenance):
        return Rejection(reason_code="invalid_phase_history", message="invalid phase_history_provenance")
    if not isinstance(state.status, Status):
        return Rejection(reason_code="invalid_phase_history", message="invalid status")

    if predecessor_chain is not None:
        checked_chain = _canonical_source_ref_tuple(
            predecessor_chain,
            field_name="predecessor_chain",
            reason_code="invalid_phase_history",
        )
        if isinstance(checked_chain, Rejection):
            return checked_chain
        predecessor_chain = checked_chain

    phase_visits_seq = _canonical_tuple(
        state.phase_visits, field_name="phase_visits", reason_code="invalid_phase_history"
    )
    if isinstance(phase_visits_seq, Rejection):
        return phase_visits_seq
    phase_transitions_seq = _canonical_tuple(
        state.phase_transitions,
        field_name="phase_transitions",
        reason_code="invalid_phase_history",
    )
    if isinstance(phase_transitions_seq, Rejection):
        return phase_transitions_seq

    run_order = _build_run_order_index(state, predecessor_chain)

    seen_visit_ids: set[str] = set()
    visits_by_id: dict[str, PhaseVisit] = {}
    visits_by_phase: dict[Phase, list[PhaseVisit]] = {p: [] for p in PHASE_ORDER}
    open_visits: list[PhaseVisit] = []

    for visit in phase_visits_seq:
        if not isinstance(visit, PhaseVisit):
            return Rejection(reason_code="invalid_phase_history", message="phase_visits must contain PhaseVisit")
        if not _is_valid_opaque_id(visit.visit_id):
            return Rejection(reason_code="invalid_phase_history", message="invalid visit_id")
        if visit.visit_id in seen_visit_ids:
            return Rejection(
                reason_code="invalid_phase_history",
                message="duplicate visit_id in phase_visits",
                details={"visit_id": visit.visit_id},
            )
        seen_visit_ids.add(visit.visit_id)
        visits_by_id[visit.visit_id] = visit

        v_ident = _validate_identity(visit.identity)
        if isinstance(v_ident, Rejection):
            return Rejection(reason_code="invalid_phase_history", message="invalid visit identity")
        if not isinstance(visit.phase, Phase) or not isinstance(visit.outcome, PhaseVisitOutcome):
            return Rejection(reason_code="invalid_phase_history", message="invalid visit phase or outcome")
        if not _is_strict_int(visit.entered_revision) or visit.entered_revision < 0:
            return Rejection(reason_code="invalid_phase_history", message="entered_revision must be non-negative int")

        enter_snap = _validate_source_ref(visit.entered_snapshot)
        if isinstance(enter_snap, Rejection):
            return Rejection(reason_code="invalid_phase_history", message="invalid entered_snapshot")
        if enter_snap.revision != visit.entered_revision:
            return Rejection(
                reason_code="invalid_phase_history",
                message="entered_snapshot.revision must match entered_revision",
                details={"visit_id": visit.visit_id},
            )
        if enter_snap.phase_visit_id != visit.visit_id:
            return Rejection(
                reason_code="invalid_phase_history",
                message="entered_snapshot.phase_visit_id must match visit_id",
                details={"visit_id": visit.visit_id},
            )
        if (enter_snap.scan_id, enter_snap.run_id) != (visit.identity.scan_id, visit.identity.run_id):
            return Rejection(
                reason_code="invalid_phase_history",
                message="entered_snapshot execution identity must match visit.identity",
                details={"visit_id": visit.visit_id},
            )

        v_consumed = _canonical_artifact_tuple(
            visit.consumed_artifact_refs,
            field_name="consumed_artifact_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(v_consumed, Rejection):
            return v_consumed
        v_produced = _canonical_artifact_tuple(
            visit.produced_artifact_refs,
            field_name="produced_artifact_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(v_produced, Rejection):
            return v_produced
        visit = replace(
            visit, consumed_artifact_refs=v_consumed, produced_artifact_refs=v_produced
        )
        visits_by_id[visit.visit_id] = visit

        if visit.outcome in OPEN_VISIT_OUTCOMES:
            if visit.exited_revision is not None or visit.exited_snapshot is not None:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="open visit must not have exited_revision or exited_snapshot",
                    details={"visit_id": visit.visit_id},
                )
            open_visits.append(visit)
        else:
            if visit.exited_revision is None or visit.exited_snapshot is None:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="closed visit requires both exited_revision and exited_snapshot",
                    details={"visit_id": visit.visit_id},
                )
            if not _is_strict_int(visit.exited_revision) or visit.exited_revision < 0:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="exited_revision must be a non-negative integer",
                    details={"visit_id": visit.visit_id},
                )
            if not _is_non_empty_text(visit.reason_code):
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="closed visit requires a non-empty reason_code",
                    details={"visit_id": visit.visit_id},
                )
            exit_snap = _validate_source_ref(visit.exited_snapshot)
            if isinstance(exit_snap, Rejection):
                return Rejection(reason_code="invalid_phase_history", message="invalid exited_snapshot")
            if exit_snap.revision != visit.exited_revision:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="exited_snapshot.revision must match exited_revision",
                    details={"visit_id": visit.visit_id},
                )
            if exit_snap.phase_visit_id != visit.visit_id:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="exited_snapshot.phase_visit_id must match visit_id",
                    details={"visit_id": visit.visit_id},
                )

            enter_run = (enter_snap.scan_id, enter_snap.run_id)
            exit_run = (exit_snap.scan_id, exit_snap.run_id)
            if enter_run == exit_run:
                if visit.exited_revision < visit.entered_revision:
                    return Rejection(
                        reason_code="invalid_phase_history",
                        message="within one execution exited_revision cannot precede entered_revision",
                        details={"visit_id": visit.visit_id},
                    )
            else:
                # 跨ぎ実行の終了は前任連鎖上の後継順序で検証する（ローカル数値の単純比較は不可）。
                if enter_run not in run_order or exit_run not in run_order:
                    return Rejection(
                        reason_code="invalid_phase_history",
                        message="cross-run visit exit requires verified predecessor-chain placement",
                        details={"visit_id": visit.visit_id},
                    )
                if run_order[exit_run] <= run_order[enter_run]:
                    return Rejection(
                        reason_code="invalid_phase_history",
                        message="cross-run visit exit must belong to a successor run in predecessor chain",
                        details={"visit_id": visit.visit_id},
                    )

        visits_by_phase[visit.phase].append(visit)

    # 同時に開いている訪問は最大 1 件。
    if len(open_visits) > 1:
        return Rejection(
            reason_code="invalid_phase_history",
            message="at most one open active/waiting visit may exist",
            details={"open_visit_ids": tuple(v.visit_id for v in open_visits)},
        )

    if state.status in TERMINAL_STATUSES:
        if open_visits:
            return Rejection(
                reason_code="invalid_phase_history",
                message="terminal execution state cannot have an open phase visit",
                details={"open_visit_id": open_visits[0].visit_id},
            )
    else:
        if len(open_visits) != 1:
            return Rejection(
                reason_code="invalid_phase_history",
                message="non-terminal execution state requires exactly one open phase visit",
            )
        active = open_visits[0]
        if active.visit_id != state.phase_visit_id or active.phase != state.phase:
            return Rejection(
                reason_code="invalid_phase_history",
                message="state.phase and state.phase_visit_id must match the single open visit",
            )
        if state.status == Status.RUNNING and active.outcome != PhaseVisitOutcome.ACTIVE:
            return Rejection(
                reason_code="invalid_phase_history",
                message="running execution state requires an active open visit",
            )

    # 遷移レコードの一意性・参照整合性・重複進入/退出禁止・同一実行単調性を検証。
    seen_transition_ids: set[str] = set()
    entered_visits: set[str] = set()
    exited_visits: set[str] = set()
    last_rev_by_run: dict[tuple[str, str], int] = {}

    for trans in phase_transitions_seq:
        if not isinstance(trans, Transition):
            return Rejection(reason_code="invalid_phase_history", message="phase_transitions must contain Transition")
        if not _is_valid_opaque_id(trans.transition_id):
            return Rejection(reason_code="invalid_phase_history", message="invalid transition_id")
        if trans.transition_id in seen_transition_ids:
            return Rejection(
                reason_code="invalid_phase_history",
                message="duplicate transition_id in phase_transitions",
                details={"transition_id": trans.transition_id},
            )
        seen_transition_ids.add(trans.transition_id)

        t_ident = _validate_identity(trans.identity)
        if isinstance(t_ident, Rejection):
            return Rejection(reason_code="invalid_phase_history", message="invalid transition identity")
        if not _is_strict_int(trans.committed_revision) or trans.committed_revision < 0:
            return Rejection(reason_code="invalid_phase_history", message="committed_revision must be non-negative int")
        if not isinstance(trans.outcome, TransitionOutcome):
            return Rejection(reason_code="invalid_phase_history", message="invalid transition outcome")
        if trans.from_visit_id is None and trans.to_visit_id is None:
            return Rejection(
                reason_code="invalid_phase_history",
                message="transition must reference at least one visit",
                details={"transition_id": trans.transition_id},
            )
        if trans.from_visit_id is not None and trans.from_visit_id not in visits_by_id:
            return Rejection(
                reason_code="invalid_phase_history",
                message="transition from_visit_id references unknown visit",
                details={"transition_id": trans.transition_id, "from_visit_id": trans.from_visit_id},
            )
        if trans.to_visit_id is not None and trans.to_visit_id not in visits_by_id:
            return Rejection(
                reason_code="invalid_phase_history",
                message="transition to_visit_id references unknown visit",
                details={"transition_id": trans.transition_id, "to_visit_id": trans.to_visit_id},
            )
        trans_arts = _canonical_artifact_tuple(
            trans.artifact_refs,
            field_name="artifact_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(trans_arts, Rejection):
            return trans_arts

        if trans.outcome == TransitionOutcome.ENTERED:
            if trans.to_visit_id is None:
                return Rejection(reason_code="invalid_phase_history", message="ENTERED transition requires to_visit_id")
            if trans.to_visit_id in entered_visits:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="duplicate ENTERED transition for same visit",
                    details={"visit_id": trans.to_visit_id},
                )
            entered_visits.add(trans.to_visit_id)
        elif trans.outcome == TransitionOutcome.EXITED:
            if trans.from_visit_id is None:
                return Rejection(reason_code="invalid_phase_history", message="EXITED transition requires from_visit_id")
            if trans.from_visit_id in exited_visits:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="duplicate EXITED transition for same visit",
                    details={"visit_id": trans.from_visit_id},
                )
            if visits_by_id[trans.from_visit_id].outcome in OPEN_VISIT_OUTCOMES:
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="EXITED transition references an open visit",
                    details={"visit_id": trans.from_visit_id},
                )
            exited_visits.add(trans.from_visit_id)
        elif trans.outcome == TransitionOutcome.APPROVED:
            if not _is_non_empty_text(trans.boundary_decision_ref):
                return Rejection(
                    reason_code="invalid_phase_history",
                    message="APPROVED transition requires boundary_decision_ref",
                )

        run_key = (trans.identity.scan_id, trans.identity.run_id)
        prev_rev = last_rev_by_run.get(run_key)
        if prev_rev is not None and trans.committed_revision < prev_rev:
            return Rejection(
                reason_code="invalid_phase_history",
                message="same-run transitions must have non-decreasing committed_revision",
                details={"transition_id": trans.transition_id},
            )
        last_rev_by_run[run_key] = trans.committed_revision

    # 保留確認・境界計画更新の参照整合性検証。
    if state.pending_confirmation is not None:
        pc = state.pending_confirmation
        if pc.identity != state.identity:
            return Rejection(reason_code="invalid_phase_history", message="pending_confirmation identity mismatch")
        if pc.phase_visit_id not in visits_by_id:
            return Rejection(reason_code="invalid_phase_history", message="pending_confirmation references unknown visit")
        if not (_is_finite_number(pc.created_at_utc) and _is_finite_number(pc.expires_at_utc)):
            return Rejection(reason_code="invalid_phase_history", message="pending_confirmation timestamps must be finite")
        if pc.expires_at_utc < pc.created_at_utc or (pc.expires_at_utc - pc.created_at_utc) > DEFAULT_CONFIRMATION_TIMEOUT_SECONDS:
            return Rejection(
                reason_code="invalid_phase_history",
                message="pending_confirmation expiry window exceeds 600s cap or is negative",
            )
        pc_perm = _canonical_id_tuple(
            pc.permitted_work_refs,
            field_name="permitted_work_refs",
            reason_code="invalid_phase_history",
        )
        if isinstance(pc_perm, Rejection):
            return pc_perm

    if state.resume_cursor is not None:
        if not isinstance(state.resume_cursor, ResumeCursor):
            return Rejection(reason_code="invalid_phase_history", message="invalid resume_cursor")
        rc_pending = _canonical_id_tuple(
            state.resume_cursor.pending_work_ref_ids,
            field_name="pending_work_ref_ids",
            reason_code="invalid_phase_history",
        )
        if isinstance(rc_pending, Rejection):
            return rc_pending

    if state.boundary_plan_update is not None:
        bpu = state.boundary_plan_update
        if bpu.phase_visit_id not in visits_by_id or bpu.phase_visit_id != state.phase_visit_id:
            return Rejection(
                reason_code="invalid_phase_history",
                message="boundary_plan_update must bind to active visit",
            )
        if bpu.boundary_action not in (BoundaryAction.STOP, BoundaryAction.CONFIRM):
            return Rejection(
                reason_code="invalid_phase_history",
                message="boundary_plan_update action must be stop or confirm",
            )

    # フェーズ別サマリの構築（作業件数や成果物から完了を推測せず、訪問レコードのみを正とする）。
    phase_summaries: dict[Phase, PhaseSummary] = {}
    for phase in PHASE_ORDER:
        p_visits = tuple(visits_by_phase[phase])
        if not p_visits:
            absence_status = (
                "never_visited"
                if state.phase_history_provenance == HistoryProvenance.CANONICAL
                else "legacy_unknown"
            )
            phase_summaries[phase] = PhaseSummary(
                phase=phase,
                status=absence_status,
                visit_count=0,
                prior_visit_count=0,
                latest_visit_id=None,
                latest_outcome=None,
                has_incomplete_visit=False,
                visit_ids=(),
            )
        else:
            latest = p_visits[-1]
            has_incomplete = any(
                v.outcome
                in (
                    PhaseVisitOutcome.ACTIVE,
                    PhaseVisitOutcome.WAITING,
                    PhaseVisitOutcome.PARTIAL,
                    PhaseVisitOutcome.BLOCKED,
                    PhaseVisitOutcome.FAILED,
                    PhaseVisitOutcome.CANCELED,
                )
                for v in p_visits
            )
            phase_summaries[phase] = PhaseSummary(
                phase=phase,
                status=latest.outcome.value,
                visit_count=len(p_visits),
                prior_visit_count=len(p_visits) - 1,
                latest_visit_id=latest.visit_id,
                latest_outcome=latest.outcome,
                has_incomplete_visit=has_incomplete,
                visit_ids=tuple(v.visit_id for v in p_visits),
            )

    return PhaseHistorySummary(
        provenance=state.phase_history_provenance,
        visits_by_phase={p: tuple(visits_by_phase[p]) for p in PHASE_ORDER},
        phase_summaries=phase_summaries,
        open_visit_id=open_visits[0].visit_id if open_visits else None,
        total_visits=len(state.phase_visits),
        total_transitions=len(state.phase_transitions),
    )


# ---------------------------------------------------------------------------
# 補助純粋関数（操作分類・アクション可否・重複排除カバレッジ射影）
# ---------------------------------------------------------------------------


_OPERATION_CLASSIFICATION: Mapping[tuple[str, str], Phase] = MappingProxyType({
    ("config_resolve", "readiness"): Phase.PREPARE,
    ("preflight", "readiness"): Phase.PREPARE,
    ("auth_setup", "readiness"): Phase.PREPARE,
    ("crawl", "surface_discovery"): Phase.DISCOVER,
    ("login_form_capture", "surface_discovery"): Phase.DISCOVER,
    ("waf_observe", "observation"): Phase.DISCOVER,
    ("recon_navigation", "surface_discovery"): Phase.DISCOVER,
    ("plan", "attack_planning"): Phase.EXPLORE,
    ("login_form_probe", "active_probe"): Phase.EXPLORE,
    ("waf_probe", "active_probe"): Phase.EXPLORE,
    ("active_scan", "active_probe"): Phase.EXPLORE,
    ("local_verify", "explore_evaluation"): Phase.EXPLORE,
    ("final_verify", "independent_validation"): Phase.VALIDATE,
    ("coverage_audit", "independent_validation"): Phase.VALIDATE,
    ("report_export", "local_finalization"): Phase.FINALIZE,
    ("checkpoint_persist", "local_finalization"): Phase.FINALIZE,
})

_INTERNAL_NON_PHASE_OPERATIONS: frozenset[str] = frozenset({
    "checkpointing",
    "scheduling",
    "role_label_only",
})


def classify_operation(mode: Mode | str, operation: str, purpose: str) -> Phase | Rejection:
    """モード・実操作・目的に基づき正規 5 フェーズへ分類する（役割名やログ名だけで推測しない）。"""
    parsed_mode = _parse_enum(mode, Mode)
    if parsed_mode is None:
        return Rejection(reason_code="invalid_command", message="unknown mode")
    if not _is_non_empty_text(operation) or not _is_non_empty_text(purpose):
        return Rejection(reason_code="invalid_command", message="operation and purpose are required")
    op_key = operation.strip().lower()
    purpose_key = purpose.strip().lower()
    if op_key in _INTERNAL_NON_PHASE_OPERATIONS:
        return Rejection(
            reason_code="invalid_transition",
            message="internal persistence or role-only activity is not a formal phase",
            details={"operation": op_key},
        )
    phase = _OPERATION_CLASSIFICATION.get((op_key, purpose_key))
    if phase is None:
        return Rejection(
            reason_code="invalid_transition",
            message="unclassified operation/purpose pair cannot be mapped to a formal phase",
            details={"operation": op_key, "purpose": purpose_key},
        )
    return phase


def evaluate_action(
    state: ExecutionState,
    work_ref: WorkRef,
    guard_facts: GuardFacts,
) -> ActionDecision:
    """共通ゲート式に基づき単一アクションの実行可否を純粋評価する。

    - 即時 pause/stop/cancel フェンスは即座に新規送信を拒否する。
    - BoundaryPlanUpdate は現在訪問の既存承認済み作業を停止させない（ただし全ゲートは維持）。
    - Quick/Adaptive では unknown 副作用分類および LLM 動的ペイロード生成を拒否する。
    """
    facts = _validate_guard_facts(guard_facts)
    if isinstance(facts, Rejection):
        return ActionDecision(allowed=False, reason_code=facts.reason_code, details=facts.details)
    if not isinstance(state, ExecutionState):
        return ActionDecision(allowed=False, reason_code="invalid_command")
    checked_work = _validate_work_ref(work_ref, reason_code="invalid_command")
    if isinstance(checked_work, Rejection):
        return ActionDecision(allowed=False, reason_code=checked_work.reason_code, details=checked_work.details)
    work_ref = checked_work
    if facts.current_owner_epoch != state.identity.owner_epoch:
        return ActionDecision(allowed=False, reason_code="identity_mismatch")
    if state.status in TERMINAL_STATUSES:
        return ActionDecision(allowed=False, reason_code="invalid_transition")
    if state.admission_closed or state.control_intent is not None:
        return ActionDecision(allowed=False, reason_code="invalid_transition", details={"fence": "active"})
    if work_ref.phase_visit_id != state.phase_visit_id:
        return ActionDecision(allowed=False, reason_code="identity_mismatch")
    if not facts.registered_capability:
        return ActionDecision(allowed=False, reason_code="unsupported_execution_contract")
    if not facts.action_in_scope or not facts.scope_valid:
        return ActionDecision(allowed=False, reason_code="scope_changed")
    if not facts.prerequisites_current or not facts.artifacts_valid:
        return ActionDecision(allowed=False, reason_code="artifact_stale")
    if not facts.session_valid:
        return ActionDecision(allowed=False, reason_code="auth_revalidation_required")
    if not facts.grants_valid or not facts.policy_valid or not facts.explicit_approval_covers:
        return ActionDecision(allowed=False, reason_code="approval_required")
    if state.phase == Phase.EXPLORE and state.spec.plan_review_required and not facts.plan_review_completed:
        return ActionDecision(allowed=False, reason_code="approval_required")

    # 深度ポリシー評価（Quick / Adaptive）。
    if state.spec.depth in (Depth.QUICK, Depth.ADAPTIVE):
        if not facts.depth_bounds_finite_positive:
            return ActionDecision(allowed=False, reason_code="invalid_spec")
        if facts.side_effect_class in (SideEffectClass.UNKNOWN, SideEffectClass.STATE_CHANGING):
            return ActionDecision(
                allowed=False,
                reason_code="approval_required",
                details={"side_effect_class": facts.side_effect_class.value},
            )
        if facts.requires_llm_generated_payload:
            return ActionDecision(
                allowed=False,
                reason_code="unsupported_execution_contract",
                details={"reason": "llm_payload_generation_disallowed_for_depth"},
            )

    if not facts.budget_available:
        return ActionDecision(allowed=False, reason_code="budget_exhausted")
    return ActionDecision(allowed=True)


def compute_coverage_view(
    *,
    plan_revision: int,
    as_of_revision: int,
    requested_depth: Depth,
    work_refs: Sequence[WorkRef],
    frontier: FrontierState,
    known_required_unknown: bool = False,
    gap_refs: Sequence[str] = (),
    current_work_refs: Sequence[str] = (),
    next_work_refs: Sequence[str] = (),
    optional_logical_ids: frozenset[str] = frozenset(),
    not_applicable_logical_ids: frozenset[str] = frozenset(),
) -> CoverageView | Rejection:
    """論理義務 ID 単位で重複排除した CoverageView を計算する。

    - 同一 logical_id に対する再試行・複数 attempt・フェーズ再訪は二重計上しない。
    - 分母が 0 または不明のとき known_plan_fraction は None（100% ではない）。
    - Full 充足は既知必須義務が全完了・フロンティア閉鎖・ギャップ 0 のときのみ satisfied。
    """
    if not (_is_strict_int(plan_revision) and plan_revision >= 0):
        return Rejection(reason_code="invalid_command", message="plan_revision must be non-negative int")
    if not (_is_strict_int(as_of_revision) and as_of_revision >= 0):
        return Rejection(reason_code="invalid_command", message="as_of_revision must be non-negative int")
    if not isinstance(requested_depth, Depth) or not isinstance(frontier, FrontierState):
        return Rejection(reason_code="invalid_command", message="invalid requested_depth or frontier")

    # logical_id 単位で集約し、複数 attempt や再訪による二重計上を防ぐ。
    work_seq = _canonical_tuple(work_refs, field_name="work_refs", reason_code="invalid_command")
    if isinstance(work_seq, Rejection):
        return work_seq
    gaps_tuple = _canonical_text_tuple(gap_refs, field_name="gap_refs", reason_code="invalid_command")
    if isinstance(gaps_tuple, Rejection):
        return gaps_tuple
    cur_refs_tuple = _canonical_text_tuple(
        current_work_refs, field_name="current_work_refs", reason_code="invalid_command"
    )
    if isinstance(cur_refs_tuple, Rejection):
        return cur_refs_tuple
    next_refs_tuple = _canonical_text_tuple(
        next_work_refs, field_name="next_work_refs", reason_code="invalid_command"
    )
    if isinstance(next_refs_tuple, Rejection):
        return next_refs_tuple
    opt_ids = _canonical_id_frozenset(
        optional_logical_ids, field_name="optional_logical_ids", reason_code="invalid_command"
    )
    if isinstance(opt_ids, Rejection):
        return opt_ids
    na_ids = _canonical_id_frozenset(
        not_applicable_logical_ids,
        field_name="not_applicable_logical_ids",
        reason_code="invalid_command",
    )
    if isinstance(na_ids, Rejection):
        return na_ids

    latest_by_logical: dict[str, WorkRef] = {}
    for w in work_seq:
        checked_w = _validate_work_ref(w, reason_code="invalid_command")
        if isinstance(checked_w, Rejection):
            return checked_w
        latest_by_logical[checked_w.logical_id] = checked_w

    buckets = {
        "complete": 0,
        "running": 0,
        "waiting": 0,
        "failed": 0,
        "blocked": 0,
        "unknown": 0,
        "unexecuted": 0,
    }
    optional_count = 0
    not_applicable_count = 0

    for logical_id, work in latest_by_logical.items():
        if logical_id in na_ids or work.state == WorkState.NOT_APPLICABLE:
            not_applicable_count += 1
            continue
        if logical_id in opt_ids:
            optional_count += 1
            continue

        if work.state == WorkState.COMPLETE:
            buckets["complete"] += 1
        elif work.state == WorkState.RUNNING:
            buckets["running"] += 1
        elif work.state == WorkState.FAILED:
            buckets["failed"] += 1
        elif work.state == WorkState.BLOCKED:
            buckets["blocked"] += 1
        elif work.state == WorkState.UNKNOWN:
            buckets["unknown"] += 1
        elif work.state in (WorkState.PLANNED, WorkState.PARTIAL, WorkState.CANCELED, WorkState.SKIPPED):
            buckets["unexecuted"] += 1
        else:
            buckets["unknown"] += 1

    counts = CoverageCounts(**buckets)
    total_required = sum(buckets.values())
    known_required_count: int | None = None if known_required_unknown else total_required
    known_plan_fraction: float | None = (
        float(counts.complete) / float(known_required_count)
        if known_required_count is not None and known_required_count > 0
        else None
    )

    all_required_done = (
        known_required_count is not None
        and known_required_count > 0
        and counts.complete == known_required_count
        and counts.running == 0
        and counts.waiting == 0
        and counts.failed == 0
        and counts.blocked == 0
        and counts.unknown == 0
        and counts.unexecuted == 0
    )

    if known_required_count is None or (known_required_count == 0 and frontier == FrontierState.UNKNOWN):
        full_fulfillment = CoverageFulfillment.UNKNOWN
    elif (
        requested_depth == Depth.FULL
        and all_required_done
        and frontier == FrontierState.CLOSED
        and not gaps_tuple
    ):
        full_fulfillment = CoverageFulfillment.SATISFIED
    else:
        full_fulfillment = CoverageFulfillment.PARTIAL

    if requested_depth == Depth.FULL:
        fulfillment = full_fulfillment
    else:
        if known_required_count is None:
            fulfillment = CoverageFulfillment.UNKNOWN
        elif all_required_done:
            fulfillment = CoverageFulfillment.SATISFIED
        else:
            fulfillment = CoverageFulfillment.PARTIAL

    return CoverageView(
        plan_revision=plan_revision,
        as_of_revision=as_of_revision,
        requested_depth=requested_depth,
        known_required_count=known_required_count,
        required_counts=counts,
        optional_count=optional_count,
        not_applicable_count=not_applicable_count,
        frontier=frontier,
        fulfillment=fulfillment,
        full_fulfillment=full_fulfillment,
        known_plan_fraction=known_plan_fraction,
        gap_refs=gaps_tuple,
        current_work_refs=cur_refs_tuple,
        next_work_refs=next_refs_tuple,
    )


__all__ = [
    "EXECUTION_SCHEMA_VERSION",
    "DEFAULT_CONFIRMATION_TIMEOUT_SECONDS",
    "REASON_CODES",
    "BUDGET_DIMENSIONS",
    "PHASE_ORDER",
    "PHASE_INDEX",
    "SUPPORTED_BOUNDARY_PHASES",
    "LEGAL_NON_FINALIZE_EDGES",
    "REVISIT_EDGES",
    "TERMINAL_STATUSES",
    "COMPAT_TERMINAL_STATUS_MAP",
    "PHASE_REQUIRED_ARTIFACTS",
    "OPEN_VISIT_OUTCOMES",
    "CLOSED_VISIT_OUTCOMES",
    "Phase",
    "Depth",
    "Mode",
    "Actor",
    "Status",
    "BoundaryAction",
    "CoverageFulfillment",
    "FrontierState",
    "ArtifactKind",
    "ArtifactValidity",
    "WorkState",
    "PhaseVisitOutcome",
    "TransitionOutcome",
    "HistoryProvenance",
    "StartIntentKind",
    "ControlCommandKind",
    "BoundaryPlanUpdateKind",
    "ReceiptState",
    "ConfirmationDecision",
    "SideEffectClass",
    "Rejection",
    "BoundaryRule",
    "ExecutionSpec",
    "DepthBounds",
    "SpecCapabilities",
    "ExecutionIdentity",
    "SourceRef",
    "ArtifactRef",
    "WorkRef",
    "PhaseVisit",
    "PhaseVisitRecord",
    "Transition",
    "PhaseTransitionRecord",
    "StartIntent",
    "ControlCommand",
    "BoundaryPlanUpdate",
    "ContinueWithDepthCommand",
    "Receipt",
    "CommandReceipt",
    "ConfirmationRecord",
    "PlanReviewApproval",
    "ControlIntent",
    "BoundaryPlanDirective",
    "ResumeCursor",
    "BudgetSnapshot",
    "CoverageCounts",
    "CoverageView",
    "ExecutionState",
    "SourceEvidenceFacts",
    "LineageHeadFacts",
    "SourceEligibilityResult",
    "GuardFacts",
    "BoundaryReachedCommand",
    "OpenPlanConfirmationCommand",
    "ExpireConfirmationCommand",
    "CloseToFinalizeCommand",
    "CompleteFinalizeCommand",
    "StateDelta",
    "ActionDecision",
    "PhaseSummary",
    "PhaseHistorySummary",
    "command_fingerprint",
    "source_ref_to_dict",
    "is_phase_in_selected_span",
    "can_auto_revisit_phase",
    "compute_capped_confirmation_ttl",
    "validate_spec",
    "resolve_default_spec_preserving_settings",
    "validate_start_intent",
    "evaluate_source_eligibility",
    "reduce_command",
    "apply_state_delta",
    "reconcile_continuation_visits",
    "validate_phase_history",
    "classify_operation",
    "evaluate_action",
    "compute_coverage_view",
]
