"""Canonical phase/depth execution runtime owner, durable persistence, and action fences.

This module extends the single canonical run checkpoint boundary (`checkpoint.json`)
with durable phase execution state, OS-locked lineage head pointers, idempotent
command receipts, crash reconciliation, source ingress evaluation, fail-closed
legacy `agent_state.json` compatibility markers, and transport/action fences.

Design invariants:
- Single canonical writer: execution state and adapter state live inside
  `checkpoint.json` (no second phase database or parallel state writer).
- Lineage head pointer (`.phase_lineages/<lineage_id>.head.json`) holds ONLY
  minimal safe pointer and receipt lookup metadata, never copied budgets,
  work queues, findings, or attempt ledgers.
- Duplicate `command_id` lookup runs BEFORE stale-revision, stale-source, or
  terminal-`done` rejection (same semantic body replays receipt; different body
  rejects with `command_id_conflict`).
- Zero raw secrets in persisted phase metadata, lineage pointers, or receipts.
- Fail-closed on corrupt/unreconciled lineage heads, active writer conflicts,
  stale owner epochs, and pre-send persistence failures.
"""
from __future__ import annotations

import contextlib
import copy
import errno
import functools
import hashlib
import json
import logging
import math
import os
import re
import secrets
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

try:  # POSIX interprocess file lock
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

try:  # Windows interprocess file lock
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

from wscan import checkpoint as cp
from wscan import output_masks
from wscan import phase_contract as pc
from wscan import url_scope

_LOG = logging.getLogger(__name__)
LINEAGE_CONTROL_DIRNAME = ".phase_lineages"
HEAD_POINTER_SCHEMA_VERSION = 1
LEGACY_AGENT_POINTER_SCHEMA_VERSION = 2
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SENSITIVE_META_KEYS = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "private_key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "x-api-key",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "cookies",
    "bearer",
    "auth_user",
    "auth_pass",
    "totp_secret",
    "mfa_totp_secret",
    "mfa_totp_uri",
    "mfa_email_imap_password",
    "tls_client_cert_password",
    "credential",
    "credentials",
})
_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.RLock] = {}


class PhaseRuntimeError(RuntimeError):
    """Base error for phase runtime persistence or fencing failures."""


class PhaseStorageError(PhaseRuntimeError):
    """Raised when phase persistence, confinement, or deserialization fails."""


class PhaseFenceBlocked(Exception):
    """Raised when a transport or tool send is blocked by an active phase fence."""

    def __init__(self, reason_code: str, message: str = "", *, details: Mapping[str, Any] | None = None):
        self.reason_code = str(reason_code or "phase_fence_active")
        self.details = dict(details or {})
        super().__init__(message or self.reason_code)


# 権限付きの送信で、呼び出し元が毎回明示する事実。欠ければ送らない（GuardFacts の楽観的な既定値を使わない）。
SEND_FACTS: tuple[str, ...] = (
    "registered_capability", "action_in_scope", "scope_valid", "grants_valid", "session_valid",
    "policy_valid", "artifacts_valid", "prerequisites_current", "explicit_approval_covers",
    "plan_review_completed",
)
# これで閉じた検査は再開を待たずに止める（pause と違い、待っても解けない）。
_STOP_REASONS = frozenset({
    "budget_exhausted", "budget_unknown", "persistence_failed",
    "facts_unavailable", "scope_changed", "artifact_stale",
    "auth_revalidation_required", "approval_required", "unsupported_execution_contract",
})
# 検査全体ではなく、その 1 送信だけ拒否する理由（他は run 全体の admission を閉じる）。
_PER_REQUEST_DENIALS = frozenset({"action_out_of_scope", "concurrency_limit_reached"})

# 正常なフェーズ遷移で生成する成果物種別（PHASE_REQUIRED_ARTIFACTS と対になる）。
_PHASE_TRANSITION_ARTIFACT: Mapping[tuple[pc.Phase, pc.Phase], pc.ArtifactKind] = {
    (pc.Phase.DISCOVER, pc.Phase.EXPLORE): pc.ArtifactKind.SURFACE_MODEL,
    (pc.Phase.EXPLORE, pc.Phase.VALIDATE): pc.ArtifactKind.PROBE_OBSERVATIONS,
    (pc.Phase.VALIDATE, pc.Phase.FINALIZE): pc.ArtifactKind.VERIFICATION_RESULT,
}


@dataclass
class SendTicket:
    """送信 1 回分の予約。``dispatched`` になるまでは送信中に数えない。"""

    ticket_id: str
    url: str
    method: str
    resource_type: str = ""
    owner_epoch: int = 0
    dispatched: bool = False
    closed: bool = False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_safe_id(value: str, field_name: str = "id") -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise PhaseStorageError(f"{field_name} must be a non-empty string")
    if "/" in value or "\\" in value or ".." in value or "\x00" in value:
        raise PhaseStorageError(f"{field_name} contains forbidden path characters")
    if not _SAFE_ID_RE.match(value):
        raise PhaseStorageError(f"{field_name} has invalid format: {value!r}")
    return value


def _process_lock_for(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[key] = lock
        return lock


def _ensure_not_symlink(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PhaseStorageError(f"symbolic link rejected: {path.name}")


def _ensure_confined_dir(base_dir: Path, *parts: str) -> Path:
    base = Path(base_dir)
    base.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(base)
    resolved_base = base.resolve()
    cur = base
    for part in parts:
        if not isinstance(part, str) or not part or part in {".", ".."} or "/" in part or "\\" in part or ".." in part or "\x00" in part:
            raise PhaseStorageError(f"invalid path component: {part!r}")
        if part != LINEAGE_CONTROL_DIRNAME:
            _validate_safe_id(part, "path_part")
        cur = cur / part
        _ensure_not_symlink(cur)
        cur.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(cur, 0o700)
            except OSError:
                pass
    try:
        cur.resolve().relative_to(resolved_base)
    except ValueError as exc:
        raise PhaseStorageError("path escapes output base directory") from exc
    return cur


def _atomic_write_json_0600(
    path: Path,
    payload: Mapping[str, Any],
    *,
    strict_dir_fsync: bool = False,
) -> None:
    """Atomically write JSON with fsync and 0o600 permissions.

    伏せるのは呼び出し側 (``sanitize_execution_metadata``)。全文置換は digest や ID を壊す。
    """
    _ensure_not_symlink(path.parent)
    _ensure_not_symlink(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    tmp_name = f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, path)
        if os.name == "posix":
            try:
                dir_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                if strict_dir_fsync:
                    raise
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


# execution と head pointer の、システムが作る欄。部分一致で伏せると digest や ID の照合がずれ、
# 検査が止まって再開もできなくなる。任意の dict (adapter_state) には当てない。
_STRUCTURAL_KEYS = frozenset("""
    scan_id run_id lineage_id destination_scan_id destination_run_id recording_source_scan_id
    command_id request_fingerprint digest prior_digest checkpoint_relpath updated_at_utc
    visit_id phase_visit_id from_visit_id to_visit_id transition_id confirmation_id artifact_id
    entered_snapshot exited_snapshot boundary_decision_ref evidence_cursor
    artifact_refs consumed_artifact_refs produced_artifact_refs
    policy_revision scope_revision budget_revision auth_context_id
    phase start_phase end_phase from_phase to_phase after action boundary_action boundary depth requested_depth
    status state outcome kind decision actor adapter validity frontier fulfillment full_fulfillment
    history_provenance phase_history_provenance exhausted_dimensions
""".split())
# work の ID は対象由来の文字列を含み得るので、生成した部分だけを残す。
_WORK_ID_KEYS = frozenset("""
    logical_id pending_work_ref_ids permitted_work_refs current_work_refs next_work_refs gap_refs
    dependency_refs attempt_refs
""".split())
_GENERATED_WORK_ID = re.compile(r"(?:(?:wire|act|cdp)-|seed:security_headers:direct_get:)[0-9a-f]{16}")
_WORK_ID_TAIL = re.compile(r":[0-9a-f]{10,64}\Z")


def sanitize_execution_metadata(value: Any, *, record: bool = False, _key: str = "") -> Any:
    """Strip sensitive keys and redact secret values from persisted phase metadata.

    ``record`` は execution・head pointer の形が決まった dict 用で、構造値をそのまま残す。
    """
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            low = ks.strip().lower()
            if low in _SENSITIVE_META_KEYS:
                continue
            cleaned[ks] = sanitize_execution_metadata(v, record=record, _key=low)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_execution_metadata(item, record=record, _key=_key) for item in value]
    if isinstance(value, str):
        if record and _key in _STRUCTURAL_KEYS:
            return value
        if record and _key in _WORK_ID_KEYS:
            if _GENERATED_WORK_ID.fullmatch(value):
                return value
            tail = _WORK_ID_TAIL.search(value)
            cut = tail.start() if tail else len(value)
            return sanitize_execution_metadata(value[:cut]) + value[cut:]
        masked = output_masks.mask(value)
        return url_scope.redact_secret_values(masked)
    return value


def _compute_state_digest(state_dict: Mapping[str, Any]) -> str:
    canonical = json.dumps(state_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Strict JSON Serialization / Deserialization for ExecutionState
# ---------------------------------------------------------------------------


def _identity_to_dict(identity: pc.ExecutionIdentity) -> dict[str, Any]:
    return {
        "scan_id": identity.scan_id,
        "run_id": identity.run_id,
        "lineage_id": identity.lineage_id,
        "owner_epoch": int(identity.owner_epoch),
    }


def _identity_from_dict(data: Any) -> pc.ExecutionIdentity:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("identity must be an object")
    epoch = data.get("owner_epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise PhaseStorageError("identity.owner_epoch must be a positive int")
    return pc.ExecutionIdentity(
        scan_id=_validate_safe_id(str(data.get("scan_id") or ""), "scan_id"),
        run_id=_validate_safe_id(str(data.get("run_id") or ""), "run_id"),
        lineage_id=_validate_safe_id(str(data.get("lineage_id") or ""), "lineage_id"),
        owner_epoch=epoch,
    )


def _source_ref_to_dict_opt(ref: pc.SourceRef | None) -> dict[str, Any] | None:
    if ref is None:
        return None
    return pc.source_ref_to_dict(ref)


def _source_ref_from_dict_opt(data: Any) -> pc.SourceRef | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("source_ref must be an object")
    rev = data.get("revision")
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
        raise PhaseStorageError("source_ref.revision must be a positive int")
    return pc.SourceRef(
        scan_id=_validate_safe_id(str(data.get("scan_id") or ""), "source.scan_id"),
        run_id=_validate_safe_id(str(data.get("run_id") or ""), "source.run_id"),
        revision=rev,
        phase_visit_id=_validate_safe_id(str(data.get("phase_visit_id") or ""), "source.phase_visit_id"),
    )


def _spec_to_dict(spec: pc.ExecutionSpec) -> dict[str, Any]:
    return {
        "schema_version": int(spec.schema_version),
        "depth": spec.depth.value,
        "start_phase": spec.start_phase.value,
        "end_phase": spec.end_phase.value,
        "boundaries": [{"after": b.after.value, "action": b.action.value} for b in spec.boundaries],
        "plan_review_required": bool(spec.plan_review_required),
    }


def _spec_from_dict(data: Any) -> pc.ExecutionSpec:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("spec must be an object")
    raw_boundaries = data.get("boundaries")
    if not isinstance(raw_boundaries, list):
        raise PhaseStorageError("spec.boundaries must be a list")
    boundaries = tuple(
        pc.BoundaryRule(
            after=pc.Phase(item["after"]),
            action=pc.BoundaryAction(item["action"]),
        )
        for item in raw_boundaries
        if isinstance(item, Mapping)
    )
    if len(boundaries) != len(raw_boundaries):
        raise PhaseStorageError("spec.boundaries contains invalid entries")
    return pc.ExecutionSpec(
        schema_version=int(data["schema_version"]),
        depth=pc.Depth(data["depth"]),
        start_phase=pc.Phase(data["start_phase"]),
        end_phase=pc.Phase(data["end_phase"]),
        boundaries=boundaries,
        plan_review_required=bool(data.get("plan_review_required", False)),
    )


def _visit_to_dict(visit: pc.PhaseVisit) -> dict[str, Any]:
    return {
        "visit_id": visit.visit_id,
        "identity": _identity_to_dict(visit.identity),
        "phase": visit.phase.value,
        "entered_revision": int(visit.entered_revision),
        "exited_revision": int(visit.exited_revision) if visit.exited_revision is not None else None,
        "entered_snapshot": (
            _source_ref_to_dict_opt(visit.entered_snapshot)
            if isinstance(visit.entered_snapshot, pc.SourceRef)
            else visit.entered_snapshot
        ),
        "exited_snapshot": (
            _source_ref_to_dict_opt(visit.exited_snapshot)
            if isinstance(visit.exited_snapshot, pc.SourceRef)
            else visit.exited_snapshot
        ),
        "outcome": visit.outcome.value if visit.outcome is not None else None,
        "reason_code": visit.reason_code,
        "boundary_decision_ref": visit.boundary_decision_ref,
        "consumed_artifact_refs": list(visit.consumed_artifact_refs),
        "produced_artifact_refs": list(visit.produced_artifact_refs),
    }


def _visit_from_dict(data: Any) -> pc.PhaseVisit:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("phase_visit must be an object")
    raw_entered = data.get("entered_snapshot")
    raw_exited = data.get("exited_snapshot")
    return pc.PhaseVisit(
        visit_id=_validate_safe_id(str(data["visit_id"]), "visit_id"),
        identity=_identity_from_dict(data["identity"]),
        phase=pc.Phase(data["phase"]),
        entered_revision=int(data["entered_revision"]),
        exited_revision=int(data["exited_revision"]) if data.get("exited_revision") is not None else None,
        entered_snapshot=(
            _source_ref_from_dict_opt(raw_entered)
            if isinstance(raw_entered, Mapping)
            else (str(raw_entered) if raw_entered is not None else None)
        ),
        exited_snapshot=(
            _source_ref_from_dict_opt(raw_exited)
            if isinstance(raw_exited, Mapping)
            else (str(raw_exited) if raw_exited is not None else None)
        ),
        outcome=pc.PhaseVisitOutcome(data["outcome"]) if data.get("outcome") is not None else None,
        reason_code=str(data["reason_code"]) if data.get("reason_code") is not None else None,
        boundary_decision_ref=(
            str(data["boundary_decision_ref"]) if data.get("boundary_decision_ref") is not None else None
        ),
        consumed_artifact_refs=tuple(str(x) for x in (data.get("consumed_artifact_refs") or ())),
        produced_artifact_refs=tuple(str(x) for x in (data.get("produced_artifact_refs") or ())),
    )


def _transition_to_dict(tr: pc.Transition) -> dict[str, Any]:
    return {
        "transition_id": tr.transition_id,
        "identity": _identity_to_dict(tr.identity),
        "committed_revision": int(tr.committed_revision),
        "from_visit_id": tr.from_visit_id,
        "to_visit_id": tr.to_visit_id,
        "outcome": tr.outcome.value,
        "reason_code": tr.reason_code,
        "boundary_decision_ref": tr.boundary_decision_ref,
        "artifact_refs": list(tr.artifact_refs),
    }


def _transition_from_dict(data: Any) -> pc.Transition:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("transition must be an object")
    return pc.Transition(
        transition_id=_validate_safe_id(str(data["transition_id"]), "transition_id"),
        identity=_identity_from_dict(data["identity"]),
        committed_revision=int(data["committed_revision"]),
        from_visit_id=str(data["from_visit_id"]) if data.get("from_visit_id") is not None else None,
        to_visit_id=str(data["to_visit_id"]) if data.get("to_visit_id") is not None else None,
        outcome=pc.TransitionOutcome(data["outcome"]),
        reason_code=str(data["reason_code"]),
        boundary_decision_ref=(
            str(data["boundary_decision_ref"]) if data.get("boundary_decision_ref") is not None else None
        ),
        artifact_refs=tuple(str(x) for x in (data.get("artifact_refs") or ())),
    )


def _work_ref_to_dict(work: pc.WorkRef) -> dict[str, Any]:
    adapter_val = work.adapter.value if isinstance(work.adapter, pc.Mode) else str(work.adapter)
    return {
        "logical_id": work.logical_id,
        "adapter": adapter_val,
        "phase_visit_id": work.phase_visit_id,
        "actor": work.actor.value,
        "strategy_id": work.strategy_id,
        "dependency_refs": list(work.dependency_refs),
        "attempt_refs": list(work.attempt_refs),
        "state": work.state.value,
        "reason_code": work.reason_code,
    }


def _work_ref_from_dict(data: Any) -> pc.WorkRef:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("work_ref must be an object")
    adapter_str = str(data["adapter"])
    if adapter_str not in ("normal", "agent"):
        raise PhaseStorageError(f"invalid work_ref adapter: {adapter_str!r}")
    return pc.WorkRef(
        logical_id=str(data["logical_id"]),
        adapter=adapter_str,
        phase_visit_id=str(data["phase_visit_id"]),
        actor=pc.Actor(data["actor"]),
        strategy_id=str(data["strategy_id"]),
        dependency_refs=tuple(str(x) for x in (data.get("dependency_refs") or ())),
        attempt_refs=tuple(str(x) for x in (data.get("attempt_refs") or ())),
        state=pc.WorkState(data["state"]),
        reason_code=str(data["reason_code"]) if data.get("reason_code") is not None else None,
    )


def _artifact_ref_to_dict(art: pc.ArtifactRef) -> dict[str, Any]:
    return {
        "artifact_id": art.artifact_id,
        "kind": art.kind.value,
        "producer": _identity_to_dict(art.producer),
        "phase_visit_id": art.phase_visit_id,
        "plan_revision": int(art.plan_revision),
        "policy_revision": art.policy_revision,
        "auth_context_id": art.auth_context_id,
        "evidence_cursor": art.evidence_cursor,
        "validity": art.validity.value,
    }


def _artifact_ref_from_dict(data: Any) -> pc.ArtifactRef:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("artifact_ref must be an object")
    return pc.ArtifactRef(
        artifact_id=str(data["artifact_id"]),
        kind=pc.ArtifactKind(data["kind"]),
        producer=_identity_from_dict(data["producer"]),
        phase_visit_id=str(data["phase_visit_id"]),
        plan_revision=int(data["plan_revision"]),
        policy_revision=str(data["policy_revision"]),
        auth_context_id=str(data["auth_context_id"]) if data.get("auth_context_id") is not None else None,
        evidence_cursor=str(data["evidence_cursor"]) if data.get("evidence_cursor") is not None else None,
        validity=pc.ArtifactValidity(data["validity"]),
    )


def _budget_to_dict(budget: pc.BudgetSnapshot) -> dict[str, Any]:
    return {
        "limits": {str(k): v for k, v in budget.limits.items()},
        "used": {str(k): v for k, v in budget.used.items()},
        "reserved": {str(k): v for k, v in budget.reserved.items()},
        "exhausted_dimensions": list(budget.exhausted_dimensions),
        "as_of_revision": int(budget.as_of_revision),
    }


def _budget_from_dict(data: Any) -> pc.BudgetSnapshot:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("budget_ref must be an object")
    return pc.BudgetSnapshot(
        limits=MappingProxyType(dict(data.get("limits") or {})),
        used=MappingProxyType(dict(data.get("used") or {})),
        reserved=MappingProxyType(dict(data.get("reserved") or {})),
        exhausted_dimensions=tuple(str(x) for x in (data.get("exhausted_dimensions") or ())),
        as_of_revision=int(data["as_of_revision"]),
    )


def _coverage_to_dict(cov: pc.CoverageView) -> dict[str, Any]:
    rc = cov.required_counts
    return {
        "plan_revision": int(cov.plan_revision),
        "as_of_revision": int(cov.as_of_revision),
        "requested_depth": cov.requested_depth.value,
        "known_required_count": cov.known_required_count,
        "required_counts": {
            "complete": int(rc.complete),
            "running": int(rc.running),
            "waiting": int(rc.waiting),
            "failed": int(rc.failed),
            "blocked": int(rc.blocked),
            "unknown": int(rc.unknown),
            "unexecuted": int(rc.unexecuted),
        },
        "optional_count": int(cov.optional_count),
        "not_applicable_count": int(cov.not_applicable_count),
        "frontier": cov.frontier.value,
        "fulfillment": cov.fulfillment.value,
        "full_fulfillment": cov.full_fulfillment.value,
        "known_plan_fraction": cov.known_plan_fraction,
        "gap_refs": list(cov.gap_refs),
        "current_work_refs": list(cov.current_work_refs),
        "next_work_refs": list(cov.next_work_refs),
    }


def _coverage_from_dict(data: Any) -> pc.CoverageView:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("coverage must be an object")
    rc_raw = data.get("required_counts")
    if not isinstance(rc_raw, Mapping):
        raise PhaseStorageError("coverage.required_counts must be an object")
    full_fulfillment = data.get("full_fulfillment", "unknown")
    if isinstance(full_fulfillment, bool):
        # 旧 bool は列挙値を bool() にした結果。Full の fulfillment 以外は根拠にしない。
        full_fulfillment = (data.get("fulfillment", "unknown")
                            if data.get("requested_depth") == "full" else "unknown")
    return pc.CoverageView(
        plan_revision=int(data["plan_revision"]),
        as_of_revision=int(data["as_of_revision"]),
        requested_depth=pc.Depth(data["requested_depth"]),
        known_required_count=data.get("known_required_count"),
        required_counts=pc.CoverageCounts(
            complete=int(rc_raw["complete"]),
            running=int(rc_raw["running"]),
            waiting=int(rc_raw["waiting"]),
            failed=int(rc_raw["failed"]),
            blocked=int(rc_raw["blocked"]),
            unknown=int(rc_raw["unknown"]),
            unexecuted=int(rc_raw["unexecuted"]),
        ),
        optional_count=int(data["optional_count"]),
        not_applicable_count=int(data["not_applicable_count"]),
        frontier=pc.FrontierState(data["frontier"]),
        fulfillment=pc.CoverageFulfillment(data.get("fulfillment", "unknown")),
        full_fulfillment=pc.CoverageFulfillment(full_fulfillment),
        known_plan_fraction=data.get("known_plan_fraction"),
        gap_refs=tuple(str(x) for x in (data.get("gap_refs") or ())),
        current_work_refs=tuple(str(x) for x in (data.get("current_work_refs") or ())),
        next_work_refs=tuple(str(x) for x in (data.get("next_work_refs") or ())),
    )


def _receipt_to_dict(receipt: pc.CommandReceipt) -> dict[str, Any]:
    return {
        "command_id": receipt.command_id,
        "identity": _identity_to_dict(receipt.identity),
        "admitted_revision": int(receipt.admitted_revision),
        "applied_revision": int(receipt.applied_revision) if receipt.applied_revision is not None else None,
        "state": receipt.state.value,
        "reason_code": receipt.reason_code,
        "request_fingerprint": receipt.request_fingerprint,
        "destination_scan_id": receipt.destination_scan_id,
        "destination_run_id": receipt.destination_run_id,
    }


def _receipt_from_dict(data: Any) -> pc.CommandReceipt:
    if not isinstance(data, Mapping):
        raise PhaseStorageError("receipt must be an object")
    return pc.CommandReceipt(
        command_id=str(data["command_id"]),
        identity=_identity_from_dict(data["identity"]),
        admitted_revision=int(data["admitted_revision"]),
        applied_revision=int(data["applied_revision"]) if data.get("applied_revision") is not None else None,
        state=pc.ReceiptState(data["state"]),
        reason_code=str(data["reason_code"]),
        request_fingerprint=str(data.get("request_fingerprint") or ""),
        destination_scan_id=(
            str(data["destination_scan_id"]) if data.get("destination_scan_id") is not None else None
        ),
        destination_run_id=(
            str(data["destination_run_id"]) if data.get("destination_run_id") is not None else None
        ),
    )


def _control_intent_to_dict(ci: pc.ControlIntent | None) -> dict[str, Any] | None:
    if ci is None:
        return None
    return {
        "kind": ci.kind.value,
        "requested_revision": int(ci.requested_revision),
        "boundary": ci.boundary,
        "command_id": ci.command_id,
    }


def _control_intent_from_dict(data: Any) -> pc.ControlIntent | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("control_intent must be an object")
    return pc.ControlIntent(
        kind=pc.ControlCommandKind(data["kind"]),
        requested_revision=int(data["requested_revision"]),
        boundary=str(data["boundary"]),
        command_id=str(data["command_id"]),
    )


def _bpu_to_dict(bpu: pc.BoundaryPlanDirective | None) -> dict[str, Any] | None:
    if bpu is None:
        return None
    return {
        "command_id": bpu.command_id,
        "phase_visit_id": bpu.phase_visit_id,
        "kind": bpu.kind.value,
        "boundary_action": bpu.boundary_action.value,
        "plan_revision": int(bpu.plan_revision),
        "ui_notice": bpu.ui_notice,
    }


def _bpu_from_dict(data: Any) -> pc.BoundaryPlanDirective | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("boundary_plan_update must be an object")
    return pc.BoundaryPlanDirective(
        command_id=str(data["command_id"]),
        phase_visit_id=str(data["phase_visit_id"]),
        kind=pc.BoundaryPlanUpdateKind(data["kind"]),
        boundary_action=pc.BoundaryAction(data["boundary_action"]),
        plan_revision=int(data["plan_revision"]),
        ui_notice=str(data.get("ui_notice") or ""),
    )


def _confirmation_to_dict(conf: pc.ConfirmationRecord | None) -> dict[str, Any] | None:
    if conf is None:
        return None
    return {
        "confirmation_id": conf.confirmation_id,
        "identity": _identity_to_dict(conf.identity),
        "phase_visit_id": conf.phase_visit_id,
        "from_phase": conf.from_phase.value,
        "to_phase": conf.to_phase.value,
        "plan_revision": int(conf.plan_revision),
        "policy_revision": conf.policy_revision,
        "auth_context_id": conf.auth_context_id,
        "scope_revision": conf.scope_revision,
        "permitted_work_refs": list(conf.permitted_work_refs),
        "budget_revision": str(conf.budget_revision),
        "created_at_utc": float(conf.created_at_utc),
        "expires_at_utc": float(conf.expires_at_utc),
        "monotonic_deadline": float(conf.monotonic_deadline) if conf.monotonic_deadline is not None else None,
        "decision": conf.decision.value,
        "decided_by": conf.decided_by,
        "decision_revision": int(conf.decision_revision) if conf.decision_revision is not None else None,
    }


def _confirmation_from_dict(data: Any) -> pc.ConfirmationRecord | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("pending_confirmation must be an object")
    return pc.ConfirmationRecord(
        confirmation_id=str(data["confirmation_id"]),
        identity=_identity_from_dict(data["identity"]),
        phase_visit_id=str(data["phase_visit_id"]),
        from_phase=pc.Phase(data["from_phase"]),
        to_phase=pc.Phase(data["to_phase"]),
        plan_revision=int(data["plan_revision"]),
        policy_revision=str(data["policy_revision"]),
        auth_context_id=str(data["auth_context_id"]) if data.get("auth_context_id") is not None else None,
        scope_revision=str(data["scope_revision"]),
        permitted_work_refs=tuple(str(x) for x in (data.get("permitted_work_refs") or ())),
        budget_revision=str(data["budget_revision"]),
        created_at_utc=float(data["created_at_utc"]),
        expires_at_utc=float(data["expires_at_utc"]),
        monotonic_deadline=float(data["monotonic_deadline"]) if data.get("monotonic_deadline") is not None else None,
        decision=pc.ConfirmationDecision(data["decision"]),
        decided_by=str(data["decided_by"]) if data.get("decided_by") is not None else None,
        decision_revision=int(data["decision_revision"]) if data.get("decision_revision") is not None else None,
    )


def _resume_cursor_to_dict(cur: pc.ResumeCursor | None) -> dict[str, Any] | None:
    if cur is None:
        return None
    return {
        "phase": cur.phase.value,
        "phase_visit_id": cur.phase_visit_id,
        "pending_work_ref_ids": list(cur.pending_work_ref_ids),
    }


def _resume_cursor_from_dict(data: Any) -> pc.ResumeCursor | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("resume_cursor must be an object")
    return pc.ResumeCursor(
        phase=pc.Phase(data["phase"]),
        phase_visit_id=str(data["phase_visit_id"]),
        pending_work_ref_ids=tuple(str(x) for x in (data.get("pending_work_ref_ids") or ())),
    )


def _plan_approval_to_dict(ap: pc.PlanReviewApproval | None) -> dict[str, Any] | None:
    if ap is None:
        return None
    return {
        "phase_visit_id": ap.phase_visit_id,
        "plan_revision": int(ap.plan_revision),
        "depth": ap.depth.value,
        "confirmation_id": ap.confirmation_id,
        "decided_by": ap.decided_by,
        "decision_revision": int(ap.decision_revision),
    }


def _plan_approval_from_dict(data: Any) -> pc.PlanReviewApproval | None:
    if data is None:
        return None
    if not isinstance(data, Mapping):
        raise PhaseStorageError("plan_review_approval must be an object or null")
    return pc.PlanReviewApproval(
        phase_visit_id=_validate_safe_id(str(data["phase_visit_id"]), "plan_review_approval.phase_visit_id"),
        plan_revision=int(data["plan_revision"]),
        depth=pc.Depth(data["depth"]),
        confirmation_id=_validate_safe_id(str(data["confirmation_id"]), "plan_review_approval.confirmation_id"),
        decided_by=str(data["decided_by"]),
        decision_revision=int(data["decision_revision"]),
    )


def execution_state_to_dict(state: pc.ExecutionState) -> dict[str, Any]:
    """Serialize an immutable ExecutionState into a sanitized JSON-compatible dict."""
    raw = {
        "schema_version": int(state.schema_version),
        "identity": _identity_to_dict(state.identity),
        "revision": int(state.revision),
        "plan_revision": int(state.plan_revision),
        "spec": _spec_to_dict(state.spec),
        "source": _source_ref_to_dict_opt(state.source),
        "inherited_head": _source_ref_to_dict_opt(state.inherited_head),
        "previous_commit": _source_ref_to_dict_opt(state.previous_commit),
        "phase": state.phase.value,
        "phase_visit_id": state.phase_visit_id,
        "phase_visits": [_visit_to_dict(v) for v in state.phase_visits],
        "phase_transitions": [_transition_to_dict(t) for t in state.phase_transitions],
        "phase_history_provenance": state.phase_history_provenance.value,
        "status": state.status.value,
        "reason_code": state.reason_code,
        "resume_cursor": _resume_cursor_to_dict(state.resume_cursor),
        "admission_closed": bool(state.admission_closed),
        "control_intent": _control_intent_to_dict(state.control_intent),
        "boundary_plan_update": _bpu_to_dict(state.boundary_plan_update),
        "pending_confirmation": _confirmation_to_dict(state.pending_confirmation),
        "plan_review_approval": _plan_approval_to_dict(state.plan_review_approval),
        "work_refs": [_work_ref_to_dict(w) for w in state.work_refs],
        "artifact_refs": [_artifact_ref_to_dict(a) for a in state.artifact_refs],
        "budget_ref": _budget_to_dict(state.budget_ref),
        "coverage": _coverage_to_dict(state.coverage),
        "receipts": {
            str(cid): _receipt_to_dict(rec)
            for cid, rec in sorted(state.receipts.items(), key=lambda kv: str(kv[0]))
        },
    }
    return sanitize_execution_metadata(raw, record=True)


def _recording_state_to_dict(state: pc.ExecutionState) -> dict[str, Any]:
    """既存の execution 形式を使い、未記録の実行証拠だけを省く。"""
    raw = execution_state_to_dict(state)
    raw.update(recording_only=True, coverage=unknown_recording_coverage(), work_counts=None)
    for field in ("receipts", "budget_ref", "work_refs", "artifact_refs", "plan_review_approval"):
        raw.pop(field, None)
    return raw


def execution_state_from_dict(data: Mapping[str, Any]) -> pc.ExecutionState:
    """Strictly deserialize ExecutionState; fail closed with PhaseStorageError on corruption."""
    if not isinstance(data, Mapping):
        raise PhaseStorageError("execution state must be a mapping")
    if "recording_only" in data and not isinstance(data["recording_only"], bool):
        raise PhaseStorageError("recording_only must be boolean")
    try:
        raw_receipts = data.get("receipts") or {}
        if not isinstance(raw_receipts, Mapping):
            raise PhaseStorageError("receipts must be a mapping")
        receipts = MappingProxyType({
            str(cid): _receipt_from_dict(rec)
            for cid, rec in raw_receipts.items()
        })
        state = pc.ExecutionState(
            schema_version=int(data["schema_version"]),
            identity=_identity_from_dict(data["identity"]),
            revision=int(data["revision"]),
            plan_revision=int(data["plan_revision"]),
            spec=_spec_from_dict(data["spec"]),
            source=_source_ref_from_dict_opt(data.get("source")),
            inherited_head=_source_ref_from_dict_opt(data.get("inherited_head")),
            previous_commit=_source_ref_from_dict_opt(data.get("previous_commit")),
            phase=pc.Phase(data["phase"]),
            phase_visit_id=_validate_safe_id(str(data["phase_visit_id"]), "phase_visit_id"),
            phase_visits=tuple(_visit_from_dict(v) for v in (data.get("phase_visits") or ())),
            phase_transitions=tuple(_transition_from_dict(t) for t in (data.get("phase_transitions") or ())),
            phase_history_provenance=pc.HistoryProvenance(data["phase_history_provenance"]),
            status=pc.Status(data["status"]),
            reason_code=str(data["reason_code"]) if data.get("reason_code") is not None else None,
            resume_cursor=_resume_cursor_from_dict(data.get("resume_cursor")),
            admission_closed=bool(data["admission_closed"]),
            control_intent=_control_intent_from_dict(data.get("control_intent")),
            boundary_plan_update=_bpu_from_dict(data.get("boundary_plan_update")),
            pending_confirmation=_confirmation_from_dict(data.get("pending_confirmation")),
            plan_review_approval=_plan_approval_from_dict(data.get("plan_review_approval")),
            work_refs=tuple(_work_ref_from_dict(w) for w in (data.get("work_refs") or ())),
            artifact_refs=tuple(_artifact_ref_from_dict(a) for a in (data.get("artifact_refs") or ())),
            budget_ref=(pc.BudgetSnapshot(limits={}, used={}, reserved={},
                                          exhausted_dimensions=(), as_of_revision=int(data["revision"]))
                        if data.get("recording_only") else _budget_from_dict(data["budget_ref"])),
            coverage=(_compute_initial_coverage(
                spec=_spec_from_dict(data["spec"]), plan_revision=int(data["plan_revision"]),
                revision=int(data["revision"]), frontier=pc.FrontierState.UNKNOWN,
                known_required_unknown=True)
                if data.get("recording_only") else _coverage_from_dict(data["coverage"])),
            receipts=receipts,
        )
    except PhaseStorageError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise PhaseStorageError(f"corrupt execution state: {exc}") from exc
    return state


# ---------------------------------------------------------------------------
# Lineage Control Lock, Head Pointer, and Crash Reconciliation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReconciledLineageHead:
    lineage_id: str
    reconciled: bool
    pointer: dict[str, Any] | None = None
    head_state: pc.ExecutionState | None = None
    head_checkpoint: cp.CheckpointState | None = None
    head_scan_dir: Path | None = None
    ancestor_chain: tuple[pc.SourceRef, ...] = ()
    receipt_index: Mapping[str, pc.CommandReceipt] = field(
        default_factory=lambda: MappingProxyType({})
    )
    unreconciled_reason: str | None = None
    conflicting_heads: tuple[pc.SourceRef, ...] = ()


def _lineage_control_dir(output_base: Path) -> Path:
    return _ensure_confined_dir(Path(output_base), LINEAGE_CONTROL_DIRNAME)


def _lineage_lock_path(output_base: Path, lineage_id: str) -> Path:
    safe_id = _validate_safe_id(lineage_id, "lineage_id")
    return _lineage_control_dir(output_base) / f"{safe_id}.lock"


def _lineage_writer_lock_path(output_base: Path, lineage_id: str) -> Path:
    safe_id = _validate_safe_id(lineage_id, "lineage_id")
    return _lineage_control_dir(output_base) / f"{safe_id}.writer.lock"


def _lineage_head_path(output_base: Path, lineage_id: str) -> Path:
    safe_id = _validate_safe_id(lineage_id, "lineage_id")
    return _lineage_control_dir(output_base) / f"{safe_id}.head.json"


def _interprocess_lock_available() -> bool:
    """Return True iff an OS-level interprocess file lock backend is available."""
    return fcntl is not None or msvcrt is not None


def _os_lock_fd(fd: int, *, nonblocking: bool) -> bool:
    """Acquire an OS-level exclusive lock on fd; fail closed if no OS backend exists."""
    if fcntl is not None:
        op = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        try:
            fcntl.flock(fd, op)
            return True
        except OSError as exc:
            if nonblocking and exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                return False
            raise
    if msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\x00")
            os.lseek(fd, 0, os.SEEK_SET)
        mode = msvcrt.LK_NBLCK if nonblocking else msvcrt.LK_LOCK
        try:
            msvcrt.locking(fd, mode, 1)
            return True
        except OSError as exc:
            if nonblocking and exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                return False
            raise
    raise PhaseStorageError("interprocess_lock_unsupported: no OS file lock backend available")


def _os_unlock_fd(fd: int) -> None:
    """Release an OS-level lock on fd."""
    if fcntl is not None:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return
    if msvcrt is not None:
        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


@contextlib.contextmanager
def _lineage_commit_lock(output_base: Path, lineage_id: str):
    """Acquire both in-process RLock and OS-level interprocess file lock for a lineage.

    Fails closed with PhaseStorageError if no OS interprocess locking backend is available.
    """
    if not _interprocess_lock_available():
        raise PhaseStorageError("interprocess_lock_unsupported: no OS file lock backend available")
    lock_path = _lineage_lock_path(output_base, lineage_id)
    _ensure_not_symlink(lock_path)
    tlock = _process_lock_for(lock_path)
    with tlock:
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(lock_path, flags, 0o600)
        try:
            _os_lock_fd(fd, nonblocking=False)
            yield
        finally:
            _os_unlock_fd(fd)
            os.close(fd)


class _ActiveWriterLease:
    """Process-scoped OS interprocess file lock marking an active lineage writer."""

    _local_leases_guard = threading.Lock()
    _local_leases: dict[str, int] = {}

    def __init__(self, output_base: Path, lineage_id: str, owner_epoch: int) -> None:
        self.path = _lineage_writer_lock_path(output_base, lineage_id)
        self.lineage_id = lineage_id
        self.owner_epoch = owner_epoch
        self._fd: int | None = None

    @property
    def _key(self) -> str:
        return str(self.path.resolve())

    def acquire(self) -> bool:
        if not _interprocess_lock_available():
            raise PhaseStorageError("interprocess_lock_unsupported: no OS file lock backend available")
        _ensure_not_symlink(self.path)
        with self._local_leases_guard:
            if self._key in self._local_leases:
                return False
            flags = os.O_RDWR | os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.path, flags, 0o600)
            try:
                locked = _os_lock_fd(fd, nonblocking=True)
            except Exception:
                os.close(fd)
                raise
            if not locked:
                os.close(fd)
                return False
            self._fd = fd
            self._local_leases[self._key] = self.owner_epoch
            return True

    def release(self) -> None:
        with self._local_leases_guard:
            if self._fd is None:
                return
            fd = self._fd
            self._fd = None
            if self._local_leases.get(self._key) == self.owner_epoch:
                self._local_leases.pop(self._key, None)
            _os_unlock_fd(fd)
            with contextlib.suppress(OSError):
                os.close(fd)

    @classmethod
    def is_locked_elsewhere(cls, output_base: Path, lineage_id: str, *, allow_epoch: int | None = None) -> bool:
        if not _interprocess_lock_available():
            raise PhaseStorageError("interprocess_lock_unsupported: no OS file lock backend available")
        path = _lineage_writer_lock_path(output_base, lineage_id)
        if not path.exists():
            return False
        _ensure_not_symlink(path)
        key = str(path.resolve())
        with cls._local_leases_guard:
            holder = cls._local_leases.get(key)
            if holder is not None:
                return allow_epoch is None or holder != allow_epoch
        flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return False
        try:
            locked = _os_lock_fd(fd, nonblocking=True)
            if not locked:
                return True
            _os_unlock_fd(fd)
            return False
        finally:
            os.close(fd)


RECORDING_LOCK_NAME = ".phase-recording.lock"


class _RecordingWriterLease(_ActiveWriterLease):
    """検査内の生存確認だけ。読取りはファイルを作らない。"""

    def __init__(self, scan_dir: Path) -> None:
        _ensure_not_symlink(scan_dir)
        self.path = scan_dir / RECORDING_LOCK_NAME
        self.owner_epoch = 1
        self._fd = None

    def acquire(self) -> bool:
        # 読取り probe が一瞬 lock を取るため、その競合だけで開始を失敗させない。
        deadline = time.monotonic() + 0.25
        while True:
            if super().acquire():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.005)

    @classmethod
    def active(cls, scan_dir: Path) -> bool:
        lease = cls(scan_dir)
        _ensure_not_symlink(lease.path)
        if not lease.path.exists():
            return False
        with cls._local_leases_guard:
            if lease._key in cls._local_leases:
                return True
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lease.path, flags)
        try:
            locked = _os_lock_fd(fd, nonblocking=True)
            if locked:
                _os_unlock_fd(fd)
            return not locked
        finally:
            os.close(fd)


def _state_source_ref(state: pc.ExecutionState) -> pc.SourceRef:
    return pc.SourceRef(
        scan_id=state.identity.scan_id,
        run_id=state.identity.run_id,
        revision=state.revision,
        phase_visit_id=state.phase_visit_id,
    )


def _build_head_pointer_payload(
    *,
    state: pc.ExecutionState,
    state_dict: Mapping[str, Any],
    output_base: Path,
    scan_dir: Path,
    receipt_index: Mapping[str, pc.CommandReceipt],
) -> dict[str, Any]:
    relpath = str(scan_dir.resolve().relative_to(Path(output_base).resolve()).as_posix())
    merged_receipts: dict[str, dict[str, Any]] = {
        str(cid): _receipt_to_dict(rec) for cid, rec in receipt_index.items()
    }
    for cid, rec in state.receipts.items():
        merged_receipts[str(cid)] = _receipt_to_dict(rec)
    payload = {
        "schema_version": HEAD_POINTER_SCHEMA_VERSION,
        "lineage_id": state.identity.lineage_id,
        "scan_id": state.identity.scan_id,
        "run_id": state.identity.run_id,
        "owner_epoch": int(state.identity.owner_epoch),
        "revision": int(state.revision),
        "phase_visit_id": state.phase_visit_id,
        "status": state.status.value,
        "digest": _compute_state_digest(state_dict),
        "checkpoint_relpath": relpath,
        "history_provenance": state.phase_history_provenance.value,
        "updated_at_utc": _utc_now_iso(),
        "receipt_index": merged_receipts,
    }
    return sanitize_execution_metadata(payload, record=True)


def _load_checkpoint_execution(scan_dir: Path) -> tuple[cp.CheckpointState | None, pc.ExecutionState | None, dict[str, Any] | None, str | None]:
    """Load canonical checkpoint.json and its execution state strictly."""
    cpath = cp.checkpoint_path(scan_dir)
    if not cpath.is_file():
        return None, None, None, "checkpoint_missing"
    try:
        _ensure_not_symlink(cpath)
        raw = json.loads(cpath.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError, PhaseStorageError) as exc:
        return None, None, None, f"checkpoint_unreadable:{type(exc).__name__}"
    if not isinstance(raw, dict):
        return None, None, None, "checkpoint_not_object"
    try:
        cstate = cp.CheckpointState.from_dict(raw)
    except Exception as exc:
        return None, None, None, f"checkpoint_invalid:{type(exc).__name__}"
    raw_exec = raw.get("execution")
    if raw_exec is None:
        return cstate, None, None, None
    if not isinstance(raw_exec, dict):
        return cstate, None, None, "execution_not_object"
    try:
        exec_state = execution_state_from_dict(raw_exec)
    except PhaseStorageError as exc:
        return cstate, None, None, f"execution_invalid:{exc}"
    cstate.updated_at = raw.get("updated_at")  # 欠落を現在時刻で埋めると、空いた時間が 0 になる
    return cstate, exec_state, raw_exec, None


def _scan_lineage_snapshots(
    output_base: Path,
    lineage_id: str,
) -> list[tuple[Path, cp.CheckpointState, pc.ExecutionState, dict[str, Any]]]:
    """Find all valid committed checkpoint snapshots belonging to lineage_id under output_base."""
    found: list[tuple[Path, cp.CheckpointState, pc.ExecutionState, dict[str, Any]]] = []
    base = Path(output_base)
    if not base.is_dir():
        return found
    for child in sorted(base.iterdir(), key=lambda p: p.name):
        if child.name == LINEAGE_CONTROL_DIRNAME or child.name.startswith("."):
            continue
        try:
            _ensure_not_symlink(child)
        except PhaseStorageError:
            continue
        if not child.is_dir():
            continue
        cstate, estate, raw_exec, err = _load_checkpoint_execution(child)
        if err is not None or cstate is None or estate is None or raw_exec is None:
            continue
        if raw_exec.get("recording_only"):
            continue
        if estate.identity.lineage_id == lineage_id:
            found.append((child, cstate, estate, raw_exec))
    return found


def reconcile_lineage_head(output_base: str | Path, lineage_id: str) -> ReconciledLineageHead:
    """Reconcile the committed lineage head pointer against canonical checkpoint snapshots.

    Recovers deterministically when a crash occurred after committing a new checkpoint
    snapshot and before updating `.head.json`. Fails closed when head pointer or
    snapshot digest is corrupt, head snapshot is missing, or competing successors exist.
    """
    base = Path(output_base)
    safe_lineage = _validate_safe_id(lineage_id, "lineage_id")
    head_path = _lineage_head_path(base, safe_lineage)

    if not head_path.is_file():
        # Fresh lineage with no head yet; check if an orphan committed snapshot exists.
        snapshots = _scan_lineage_snapshots(base, safe_lineage)
        if not snapshots:
            return ReconciledLineageHead(lineage_id=safe_lineage, reconciled=True)
        roots = [item for item in snapshots if item[2].previous_commit is None]
        if len(roots) != 1:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="conflicting_successors" if len(roots) > 1 else "head_pointer_missing",
                conflicting_heads=tuple(_state_source_ref(item[2]) for item in roots),
            )
        cur_dir, cur_cp, cur_state, cur_raw = roots[0]
        receipt_index: dict[str, pc.CommandReceipt] = dict(cur_state.receipts)
        cur_pointer = _build_head_pointer_payload(
            state=cur_state,
            state_dict=cur_raw,
            output_base=base,
            scan_dir=cur_dir,
            receipt_index=receipt_index,
        )
        _atomic_write_json_0600(head_path, cur_pointer)
    else:
        try:
            _ensure_not_symlink(head_path)
            raw_ptr = json.loads(head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, PhaseStorageError):
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        if (
            not isinstance(raw_ptr, dict)
            or raw_ptr.get("schema_version") != HEAD_POINTER_SCHEMA_VERSION
            or raw_ptr.get("lineage_id") != safe_lineage
        ):
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        rel = raw_ptr.get("checkpoint_relpath")
        if not isinstance(rel, str) or not rel or ".." in rel or rel.startswith("/"):
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        cur_candidate = base
        try:
            for part in rel_path.parts:
                cur_candidate = cur_candidate / part
                _ensure_not_symlink(cur_candidate)
        except PhaseStorageError:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        cur_dir = cur_candidate.resolve()
        try:
            cur_dir.relative_to(base.resolve())
        except ValueError:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        cur_cp, cur_state, cur_raw, err = _load_checkpoint_execution(cur_dir)
        if err is not None or cur_cp is None or cur_state is None or cur_raw is None:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="head_snapshot_missing" if err == "checkpoint_missing" else "head_snapshot_corrupt",
            )
        ptr_rev = raw_ptr.get("revision")
        if isinstance(ptr_rev, bool) or not isinstance(ptr_rev, int) or ptr_rev < 1:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        ptr_epoch = raw_ptr.get("owner_epoch")
        if isinstance(ptr_epoch, bool) or not isinstance(ptr_epoch, int) or ptr_epoch < 1:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="corrupt_head_pointer",
            )
        ptr_scan = raw_ptr.get("scan_id")
        ptr_run = raw_ptr.get("run_id")
        ptr_digest = raw_ptr.get("digest")
        actual_digest = _compute_state_digest(cur_raw)
        if (
            cur_state.identity.lineage_id != safe_lineage
            or cur_state.identity.scan_id != ptr_scan
            or cur_state.identity.run_id != ptr_run
            or cur_state.identity.owner_epoch != ptr_epoch
        ):
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="head_identity_mismatch",
            )
        # Crash recovery case 1: same scan/run committed a higher revision before pointer updated.
        same_run_advanced = cur_state.revision > ptr_rev
        # 送信意図や予約の保存は revision を上げない。直前の保存が pointer の指す内容なら、続きの 1 保存。
        same_run_advanced = same_run_advanced or (
            cur_state.revision == ptr_rev and actual_digest != ptr_digest
            and isinstance(ptr_digest, str) and cur_raw.get("prior_digest") == ptr_digest)
        if not same_run_advanced:
            if cur_state.revision != ptr_rev or actual_digest != ptr_digest:
                return ReconciledLineageHead(
                    lineage_id=safe_lineage,
                    reconciled=False,
                    unreconciled_reason="head_digest_mismatch",
                )
            if (
                cur_state.phase_visit_id != raw_ptr.get("phase_visit_id")
                or cur_state.status.value != raw_ptr.get("status")
            ):
                return ReconciledLineageHead(
                    lineage_id=safe_lineage,
                    reconciled=False,
                    unreconciled_reason="head_identity_mismatch",
                )
        receipt_index = {}
        raw_ridx = raw_ptr.get("receipt_index") or {}
        if isinstance(raw_ridx, Mapping):
            for cid, rdata in raw_ridx.items():
                try:
                    receipt_index[str(cid)] = _receipt_from_dict(rdata)
                except PhaseStorageError:
                    return ReconciledLineageHead(
                        lineage_id=safe_lineage,
                        reconciled=False,
                        unreconciled_reason="corrupt_head_pointer",
                    )
        for cid, rec in cur_state.receipts.items():
            receipt_index[str(cid)] = rec
        cur_pointer = dict(raw_ptr)
        if same_run_advanced:
            cur_pointer = _build_head_pointer_payload(
                state=cur_state,
                state_dict=cur_raw,
                output_base=base,
                scan_dir=cur_dir,
                receipt_index=receipt_index,
            )
            _atomic_write_json_0600(head_path, cur_pointer)

    # Crash recovery case 2: follow uniquely linked continuation successors (previous_commit -> head).
    snapshots = _scan_lineage_snapshots(base, safe_lineage)
    by_scan_run: dict[tuple[str, str], tuple[Path, cp.CheckpointState, pc.ExecutionState, dict[str, Any]]] = {
        (item[2].identity.scan_id, item[2].identity.run_id): item
        for item in snapshots
    }

    visited_keys: set[tuple[str, str, int]] = set()
    advanced = False
    while True:
        cur_ref = _state_source_ref(cur_state)
        key = (cur_ref.scan_id, cur_ref.run_id, cur_ref.revision)
        if key in visited_keys:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="lineage_cycle_detected",
            )
        visited_keys.add(key)
        successors = [
            item for item in snapshots
            if item[2].previous_commit is not None
            and item[2].previous_commit.scan_id == cur_ref.scan_id
            and item[2].previous_commit.run_id == cur_ref.run_id
            and item[2].previous_commit.revision == cur_ref.revision
            and (item[2].identity.scan_id, item[2].identity.run_id) != (cur_ref.scan_id, cur_ref.run_id)
        ]
        if not successors:
            break
        if len(successors) > 1:
            return ReconciledLineageHead(
                lineage_id=safe_lineage,
                reconciled=False,
                unreconciled_reason="conflicting_successors",
                conflicting_heads=tuple(_state_source_ref(item[2]) for item in successors),
            )
        cur_dir, cur_cp, cur_state, cur_raw = successors[0]
        for cid, rec in cur_state.receipts.items():
            receipt_index[str(cid)] = rec
        advanced = True

    if advanced:
        cur_pointer = _build_head_pointer_payload(
            state=cur_state,
            state_dict=cur_raw,
            output_base=base,
            scan_dir=cur_dir,
            receipt_index=receipt_index,
        )
        _atomic_write_json_0600(head_path, cur_pointer)

    # Reconstruct ancestor chain from current head backwards through previous_commit.
    ancestors: list[pc.SourceRef] = []
    seen_anc: set[tuple[str, str, int]] = set()
    walk_state: pc.ExecutionState | None = cur_state
    while walk_state is not None:
        ref = _state_source_ref(walk_state)
        ref_key = (ref.scan_id, ref.run_id, ref.revision)
        if ref_key in seen_anc:
            break
        seen_anc.add(ref_key)
        ancestors.append(ref)
        prev = walk_state.previous_commit
        if prev is None:
            break
        prev_key = (prev.scan_id, prev.run_id, prev.revision)
        prev_item = by_scan_run.get((prev.scan_id, prev.run_id))
        if prev_item is None:
            # Preserve a canonical pointer to a predecessor whose checkpoint has
            # already been pruned, but never mark a loaded predecessor visited
            # before the next iteration validates and records its full snapshot.
            if prev_key not in seen_anc:
                ancestors.append(prev)
            break
        walk_state = prev_item[2]

    return ReconciledLineageHead(
        lineage_id=safe_lineage,
        reconciled=True,
        pointer=cur_pointer,
        head_state=cur_state,
        head_checkpoint=cur_cp,
        head_scan_dir=cur_dir,
        ancestor_chain=tuple(reversed(ancestors)),
        receipt_index=MappingProxyType(dict(receipt_index)),
    )


def write_legacy_agent_state_pointer(
    scan_dir: str | Path,
    *,
    identity: pc.ExecutionIdentity,
    revision: int,
) -> Path:
    """Write a fail-closed compatibility marker to agent_state.json.

    Legacy `AgentRunState.from_dict` enforces `schema_version == 1`, so writing
    `schema_version == 2` guarantees legacy Agent resume cannot silently load or
    diverge from canonical `checkpoint.json` (`adapter_state.agent`).
    """
    path = Path(scan_dir) / "agent_state.json"
    marker = sanitize_execution_metadata({
        "schema_version": LEGACY_AGENT_POINTER_SCHEMA_VERSION,
        "delegated_to": cp.CHECKPOINT_FILENAME,
        "canonical_authority": "vulix.checkpoint",
        "scan_id": identity.scan_id,
        "run_id": identity.run_id,
        "lineage_id": identity.lineage_id,
        "revision": int(revision),
        "note": "Canonical state is stored in checkpoint.json under execution and adapter_state.agent.",
    }, record=True)
    _atomic_write_json_0600(path, marker)
    return path


# ---------------------------------------------------------------------------
# Single Canonical Run Owner (PhaseRunOwner)
# ---------------------------------------------------------------------------


def _default_budget_snapshot(
    *,
    limits: Mapping[str, int | float] | None = None,
    used: Mapping[str, int | float] | None = None,
    reserved: Mapping[str, int | float] | None = None,
    revision: int = 1,
) -> pc.BudgetSnapshot:
    lim = dict(limits or {})  # 上限は指定されたものだけ（内部の既定値を上限にしない）
    usd = {k: 0 for k in ("target_requests", "active_seconds", "work_steps", "concurrency", *lim)}
    if used:
        usd.update(dict(used))
    res = {k: 0 for k in ("target_requests", "concurrency", *lim)}
    if reserved:
        res.update(dict(reserved))
    exhausted = tuple(
        k for k, v in lim.items()
        if isinstance(v, (int, float)) and not isinstance(v, bool) and (usd.get(k, 0) + res.get(k, 0)) >= v
    )
    return pc.BudgetSnapshot(
        limits=MappingProxyType(lim),
        used=MappingProxyType(usd),
        reserved=MappingProxyType(res),
        exhausted_dimensions=exhausted,
        as_of_revision=revision,
    )


_ALLOWED_EXACT_GAPS: frozenset[str] = frozenset({
    "evidence_missing",
    "evidence_logging_failed",
    "phase_document_not_judged",
    "phase_concurrency_wait_timeout",
    "phase_finish_failed",
    "phase_coverage_sync_failed",
    "phase_navigation_identity_ambiguous",
    "completion_evidence_restore_failed",
    "completion_plan_not_persisted",
    "completion_plan_changed",
    "completion_manifest_write_failed",
    "llm_budget:scan_budget",
    "llm_budget:budget_unknown",
    "llm_budget:exhausted",
    "llm_exhausted",
    "phase_error",
    "coverage_gap",
})
_SAFE_CHECK_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_PLANNED_GAP_PREFIXES: tuple[str, ...] = ("unknown_plan:", "evidence_incomplete:")


def _is_planned_gap(gap: str) -> bool:
    return gap == "evidence_missing" or gap.startswith(_PLANNED_GAP_PREFIXES)


def normalize_gap_ref(raw: Any, *, known_checks: frozenset[str] = frozenset()) -> str:
    """gap 文字列を固定理由コードと安全な検査名のみへ正規化する（未知文字列は保存しない）。"""
    text = str(raw or "").strip()
    if not text:
        return ""
    if text in _ALLOWED_EXACT_GAPS:
        return text
    for prefix in _PLANNED_GAP_PREFIXES:
        if text.startswith(prefix):
            check = text[len(prefix):]
            if _SAFE_CHECK_NAME_RE.match(check) and check in known_checks:
                return f"{prefix}{check}"
            return "coverage_gap"
    if text.startswith("llm_budget:"):
        return "llm_budget:exhausted"
    if text.startswith("llm_exhausted"):
        return "llm_exhausted"
    if text.startswith("phase_"):
        return "phase_error"
    return "coverage_gap"


def _safe_decision_work_id(check: str, unit_key: str) -> str:
    digest = hashlib.sha256(f"{check}\0{unit_key}".encode("utf-8", "replace")).hexdigest()[:16]
    safe_check = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(check or "check"))[:32] or "check"
    return f"decision:{safe_check}:{digest}"


def reconcile_coverage_inputs(
    reconciled: Mapping[str, Any] | None, *, selected_checks: Sequence[str],
    existing_work_refs: Sequence[pc.WorkRef], phase_visit_id: str,
    frontier: pc.FrontierState, extra_gaps: Sequence[str] = (),
) -> tuple[tuple[pc.WorkRef, ...], pc.FrontierState, bool, tuple[str, ...]]:
    """永続 detector 判定（reconcile_evidence 出力）を compute_coverage_view 入力へ変換する（純粋）。"""
    by_logical: dict[str, pc.WorkRef] = {w.logical_id: w for w in existing_work_refs}
    order: list[str] = [w.logical_id for w in existing_work_refs]
    selected = sorted({str(c) for c in selected_checks if str(c).strip()})
    known_checks = frozenset(c for c in selected if _SAFE_CHECK_NAME_RE.match(c))
    gaps: set[str] = set()
    for raw_g in extra_gaps:
        norm = normalize_gap_ref(raw_g, known_checks=known_checks)
        if norm:
            gaps.add(norm)
    known_unknown = False
    checks_map = reconciled.get("checks") if isinstance(reconciled, Mapping) else None
    if not isinstance(checks_map, Mapping):
        if selected:
            known_unknown = True
            gaps.add("evidence_missing")
    else:
        if reconciled.get("logging_failed"):
            known_unknown = True
            gaps.add("evidence_logging_failed")
        for check in selected:
            if check not in checks_map:
                known_unknown = True
                gaps.add(normalize_gap_ref(f"unknown_plan:{check}", known_checks=known_checks))
        for check, cinfo in sorted(checks_map.items()):
            units = cinfo.get("units") if isinstance(cinfo, Mapping) else None
            if not isinstance(units, Mapping) or not units:
                known_unknown = True
                gaps.add(normalize_gap_ref(f"unknown_plan:{check}", known_checks=known_checks))
                continue
            for unit_key, uinfo in sorted(units.items()):
                lid = _safe_decision_work_id(str(check), str(unit_key))
                prev = by_logical.get(lid)
                if prev is not None and prev.state == pc.WorkState.COMPLETE:
                    continue
                u_status = str((uinfo or {}).get("status", "")) if isinstance(uinfo, Mapping) else ""
                if u_status == "COMPLETE":
                    w_state, reason = pc.WorkState.COMPLETE, "detector_decision_complete"
                elif u_status == "PARTIAL":
                    w_state, reason = pc.WorkState.PARTIAL, "detector_decision_partial"
                else:
                    w_state, reason = pc.WorkState.UNKNOWN, "evidence_incomplete"
                    gaps.add(normalize_gap_ref(f"evidence_incomplete:{check}", known_checks=known_checks))
                ref = pc.WorkRef(logical_id=lid, phase_visit_id=phase_visit_id, adapter="normal",
                                 actor=pc.Actor.SCANNER, strategy_id=f"decision:{check}",
                                 dependency_refs=(), attempt_refs=(), state=w_state, reason_code=reason)
                if lid not in by_logical:
                    order.append(lid)
                by_logical[lid] = ref
    if not by_logical and frontier == pc.FrontierState.UNKNOWN:
        known_unknown = True
    return tuple(by_logical[lid] for lid in order), frontier, known_unknown, tuple(sorted(gaps))


def _compute_initial_coverage(
    *,
    spec: pc.ExecutionSpec,
    plan_revision: int,
    revision: int,
    work_refs: Sequence[pc.WorkRef] = (),
    frontier: pc.FrontierState = pc.FrontierState.OPEN,
    known_required_unknown: bool = False,
    gap_refs: Sequence[str] = (),
) -> pc.CoverageView:
    cov = pc.compute_coverage_view(
        plan_revision=plan_revision,
        as_of_revision=revision,
        requested_depth=spec.depth,
        work_refs=tuple(work_refs),
        frontier=frontier,
        known_required_unknown=known_required_unknown,
        gap_refs=tuple(gap_refs),
    )
    if isinstance(cov, pc.Rejection):
        raise PhaseStorageError(f"failed to compute coverage view: {cov.reason_code}")
    return cov


def _charge_interrupted_time(budget: pc.BudgetSnapshot, saved_at: Any) -> pc.BudgetSnapshot:
    """最後の保存から今までは稼働していたか分からない。時間に上限があれば全部使った側に数える。"""
    if budget.limits.get("active_seconds") is None:
        return budget
    used, spent = dict(budget.used), budget.used.get("active_seconds")
    gap = time.time() - saved_at if isinstance(saved_at, (int, float)) else math.nan
    used["active_seconds"] = spent + gap if spent is not None and math.isfinite(gap) and gap >= 0 else None
    return PhaseRunOwner._with_exhausted(budget, used, dict(budget.reserved))


def _same_writer_lock(base: Path, lineage_id: str, head_cp: cp.CheckpointState | None) -> bool:
    """head を書いた owner が持っていた lock と同じ file か。差し替え・コピーは生存を確かめられないので断る。"""
    recorded = ((head_cp.execution if head_cp else None) or {}).get("writer_lock_ino")
    if type(recorded) is not int or recorded <= 0:  # 無い・型違い・inode の使えない環境
        return False
    try:
        current = os.lstat(_lineage_writer_lock_path(base, lineage_id))
    except FileNotFoundError:
        return False
    return stat.S_ISREG(current.st_mode) and current.st_ino == recorded


def _work_ids_by_state(state: pc.ExecutionState) -> tuple[frozenset[str], frozenset[str]]:
    completed = frozenset(w.logical_id for w in state.work_refs if w.state == pc.WorkState.COMPLETE)
    sent_or_unknown = frozenset(
        w.logical_id for w in state.work_refs
        if w.state in (pc.WorkState.UNKNOWN, pc.WorkState.RUNNING)
    )
    return completed, sent_or_unknown


def _under_dispatch_lock(method):
    """command の組み立て（revision の読取り）から適用までを、操作者の command と直列にする。"""
    @functools.wraps(method)
    def locked(self, *args, **kwargs):
        with self._dispatch_lock:
            return method(self, *args, **kwargs)
    return locked


class PhaseRunOwner:
    """Single canonical owner for durable phase execution state and action fences."""

    def __init__(
        self,
        *,
        output_base: str | Path,
        scan_dir: str | Path,
        checkpoint_state: cp.CheckpointState,
        execution_state: pc.ExecutionState,
        mode: pc.Mode = pc.Mode.NORMAL,
        adapter_state: dict[str, Any] | None = None,
        receipt_index: Mapping[str, pc.CommandReceipt] | None = None,
        fault_hook: Callable[[str], None] | None = None,
        writer_lease: _ActiveWriterLease | None = None,
        controller: Any = None,
        test_value_runtime: Any = None,
        write_legacy_agent_pointer: bool = False,
        recording_only: bool = False,
    ) -> None:
        self.output_base = Path(output_base)
        self.scan_dir = Path(scan_dir)
        self.checkpoint_state = checkpoint_state
        self.execution_state = execution_state
        self._committed_execution_state = execution_state
        self.mode = mode
        self.adapter_state: dict[str, Any] = copy.deepcopy(adapter_state) if adapter_state else {}
        self._receipt_index: dict[str, pc.CommandReceipt] = dict(receipt_index or {})
        for cid, rec in execution_state.receipts.items():
            self._receipt_index[str(cid)] = rec
        self.fault_hook = fault_hook
        self._writer_lease = writer_lease
        self._controller = controller
        self.test_value_runtime = test_value_runtime
        self._write_legacy_agent_pointer = bool(write_legacy_agent_pointer)
        self._dispatch_lock = threading.RLock()
        self._in_flight_actions: dict[str, pc.WorkRef] = {}
        self._persistence_failed = False
        self._closed = False
        self.__recording_only = bool(recording_only)
        self._recording_unavailable: str | None = None
        completed, sent_or_unknown = _work_ids_by_state(execution_state)
        self._completed_work_ids: set[str] = set(completed)
        self._unknown_work_ids: set[str] = set(sent_or_unknown)
        # 権限付きの送信判定。fact_provider(url, method, resource_type) は SEND_FACTS を返す。
        self.fact_provider: Callable[[str, str, str], Mapping[str, Any]] | None = None
        self._open_tickets: dict[str, SendTicket] = {}
        self._ticket_dispatched: set[str] = set()
        self._slot_waiters: set[tuple[Any, Any]] = set()
        self._state_waiters: set[tuple[Any, Any]] = set()
        self._llm_exhausted_dimensions: set[str] = set()
        self._closed_early = False  # 後の区切りが reason_code を上書きしても残す
        self._abort_requested = False
        self.pause_hits = 0  # 一時停止で断った送信の回数。当たった試行は再開後にやり直す。
        self.pause_background = 0  # 試行に所属しない拒否。開いている単位を未完にする。
        self.unsafe_dispatches = 0  # 送った状態変更の要求数（やり直しの可否）
        self._pause_commands: set[str] = set()
        self._unit_open = False  # 区切り停止で送り切る単位があるか
        self._clock_mark = (None if self.__recording_only or execution_state.status != pc.Status.RUNNING
                            else time.monotonic())

    @property
    def recording_only(self) -> bool:
        """作成時に固定する。記録を実行権限へ昇格させない。"""
        return self.__recording_only

    @property
    def identity(self) -> pc.ExecutionIdentity:
        return self.execution_state.identity

    @property
    def lineage_id(self) -> str:
        return self.execution_state.identity.lineage_id

    @property
    def revision(self) -> int:
        return self.execution_state.revision

    @property
    def owner_epoch(self) -> int:
        return self.execution_state.identity.owner_epoch

    @property
    def in_flight_count(self) -> int:
        with self._dispatch_lock:
            return len(self._in_flight_actions)

    def attach_controller(self, controller: Any) -> None:
        self._controller = controller
        if not self.recording_only:
            controller.authority_owner = self  # キー入力の操作を型付きの規則に合わせる
        self._sync_controller_fence()

    def close(self) -> None:
        """Release active writer lease when execution finishes or aborts."""
        self._closed = True
        if self._writer_lease is not None:
            self._writer_lease.release()

    def _fire_fault(self, stage: str) -> None:
        if self.fault_hook is not None:
            self.fault_hook(stage)

    def _sync_controller_fence(self) -> None:
        if self.recording_only:
            return
        ctrl = self._controller
        if ctrl is None:
            return
        if self.fence_active():
            reason = self.execution_state.reason_code or "phase_fence_active"
            is_pause = (
                self.execution_state.control_intent is not None
                and self.execution_state.control_intent.kind == pc.ControlCommandKind.PAUSE
            )
            if self._stopping_at_boundary() and hasattr(ctrl, "request_abort"):
                # 区切り停止: fence は立てたまま待ちを解き、今の単位を送り切って次の区切りで止める。
                ctrl.install_phase_fence(reason)
                ctrl.request_abort(finish_units=True)
                self._notify_slot_waiters()
                return
            immediate_abort = (
                self.execution_state.status in pc.TERMINAL_STATUSES
                or (self.execution_state.status == pc.Status.STOPPING and not is_pause)
                or self._persistence_failed
                or (self.execution_state.reason_code in _STOP_REASONS
                    and not (self.execution_state.status == pc.Status.WAITING_FOR_HUMAN
                             and self.execution_state.pending_confirmation is not None
                             and self.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING))
                or (
                    self.execution_state.control_intent is not None
                    and self.execution_state.control_intent.kind == pc.ControlCommandKind.CANCEL
                )
            )
            if hasattr(ctrl, "install_phase_fence"):
                ctrl.install_phase_fence(reason, immediate_abort=immediate_abort)
            elif immediate_abort and hasattr(ctrl, "request_abort"):
                ctrl.request_abort(finish_units=False)
            elif hasattr(ctrl, "request_pause"):
                ctrl.request_pause()
        else:
            if hasattr(ctrl, "clear_phase_fence"):
                ctrl.clear_phase_fence()
        self._notify_slot_waiters()

    def _intent_is(self, kind: pc.ControlCommandKind) -> bool:
        st = self.execution_state
        return (not self.recording_only and not self._persistence_failed
                and st.status not in pc.TERMINAL_STATUSES
                and st.control_intent is not None and st.control_intent.kind == kind)

    def pause_pending(self) -> bool:
        """利用者の一時停止が効いている（再開すれば続けられる）。"""
        return self._intent_is(pc.ControlCommandKind.PAUSE)

    def _stopping_at_boundary(self) -> bool:
        return self._intent_is(pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY)

    def sends_halted(self) -> bool:
        """中止すべきか。一時停止と、送り切る単位が残る区切り停止は中止ではない。"""
        return self.fence_active() and not (
            self.pause_pending() or (self._stopping_at_boundary() and self._unit_open))

    def _gate_state(self) -> pc.ExecutionState:
        """区切り停止中の今の単位は、実行中と同じ条件で判定する。"""
        if self._stopping_at_boundary() and self._unit_open:
            return replace(self.execution_state, status=pc.Status.RUNNING,
                           admission_closed=False, control_intent=None)
        return self.execution_state

    def check_owner(self) -> None:
        """待っている間の owner 失効を見つける（失効したら閉じる）。"""
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            self._require_head()

    def fence_active(self) -> bool:
        """True iff immediate fence/admission-closure is active.

        BoundaryPlanUpdate (finish_current_phase_then_boundary) alone does NOT
        activate the immediate fence; current bounded phase work continues until
        boundary exit.
        """
        if self.recording_only:
            return False
        if self._persistence_failed:
            return True
        st = self.execution_state
        if st.status in pc.TERMINAL_STATUSES:
            return True
        if st.admission_closed or st.control_intent is not None:
            return True
        return False

    def _persist_locked(
        self,
        new_state: pc.ExecutionState,
        *,
        update_pointer: bool = True,
    ) -> dict[str, Any]:
        """Atomically persist checkpoint.json then update lineage head pointer.

        Caller MUST hold `_lineage_commit_lock(self.output_base, self.lineage_id)`.
        """
        if self.recording_only:
            return self._persist_recording(new_state)
        # 受理と drain 完了を区別する。既存の保存に載せ、追加の書込みはしない。
        intent = new_state.control_intent
        if intent is not None and intent.kind == pc.ControlCommandKind.PAUSE:
            self._pause_commands.add(str(intent.command_id))
        if new_state.status in pc.TERMINAL_STATUSES or new_state.status == pc.Status.PAUSED:
            # paused に届かなかった pause は、後の停止で効いたことにしない。
            unmet = self._pause_commands if new_state.status != pc.Status.PAUSED else set()
            settled = {cid: replace(rec, state=(pc.ReceiptState.REJECTED if str(cid) in unmet
                                                else pc.ReceiptState.APPLIED),
                                    applied_revision=new_state.revision)
                       if rec.state == pc.ReceiptState.REQUESTED and rec.identity == new_state.identity else rec
                       for cid, rec in new_state.receipts.items()}
            new_state = replace(new_state, receipts=settled)
        projected_budget, next_clock_mark = self._project_budget(new_state.budget_ref, new_state.status)
        new_state = replace(new_state, budget_ref=projected_budget)
        state_dict = execution_state_to_dict(new_state)
        clean_adapter = sanitize_execution_metadata(self.adapter_state) if self.adapter_state else None
        self._fire_fault("before_snapshot")

        # Keep V1 frozen test_values snapshot aligned if attached.
        if self.test_value_runtime is not None and hasattr(self.test_value_runtime, "snapshot"):
            self.checkpoint_state.test_values = self.test_value_runtime.snapshot()

        prev_exec = self.checkpoint_state.execution
        prev_adapter = self.checkpoint_state.adapter_state
        if prev_exec:  # pointer が 1 保存ぶん遅れて落ちたことを、復旧側が見分けるための鎖
            state_dict["prior_digest"] = _compute_state_digest(prev_exec)
        if self._writer_lease is not None and self._writer_lease._fd is not None:
            state_dict["writer_lock_ino"] = os.fstat(self._writer_lease._fd).st_ino
        self.checkpoint_state.execution = state_dict
        self.checkpoint_state.adapter_state = clean_adapter
        self.checkpoint_state.updated_at = time.time()
        try:
            cp.save_checkpoint(self.scan_dir, self.checkpoint_state, durable=True)
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.chmod(cp.checkpoint_path(self.scan_dir), 0o600)
            if self._write_legacy_agent_pointer or self.mode in (pc.Mode.AGENT, pc.Mode.HYBRID):
                write_legacy_agent_state_pointer(
                    self.scan_dir,
                    identity=new_state.identity,
                    revision=new_state.revision,
                )
        except Exception:
            self.checkpoint_state.execution = prev_exec
            self.checkpoint_state.adapter_state = prev_adapter
            raise

        self._fire_fault("after_snapshot_before_pointer")

        if update_pointer:
            next_receipts = dict(self._receipt_index)
            for cid, rec in new_state.receipts.items():
                next_receipts[str(cid)] = rec
            pointer = _build_head_pointer_payload(
                state=new_state,
                state_dict=state_dict,
                output_base=self.output_base,
                scan_dir=self.scan_dir,
                receipt_index=next_receipts,
            )
            _atomic_write_json_0600(
                _lineage_head_path(self.output_base, self.lineage_id),
                pointer,
                strict_dir_fsync=True,
            )
            self._receipt_index = next_receipts

        self._clock_mark = next_clock_mark
        self.execution_state = new_state
        self._committed_execution_state = new_state
        self._sync_controller_fence()
        self._notify_state_waiters()
        self._fire_fault("after_pointer_before_ack")
        return state_dict

    def _persist_recording(self, new_state: pc.ExecutionState) -> dict[str, Any]:
        """checkpoint の原子的置換だけを確定点とする。"""
        if self._closed or self._recording_unavailable or self._persistence_failed:
            raise PhaseStorageError("recording_writer_closed")
        self._fire_fault("before_snapshot")
        raw = _recording_state_to_dict(new_state)
        if hasattr(self, "recording_source_scan_id"):
            raw.update(recording_source_scan_id=self.recording_source_scan_id,
                       recording_history_inherited=False)
        previous = self.checkpoint_state.execution
        self.checkpoint_state.execution = raw
        try:
            cp.save_checkpoint(self.scan_dir, self.checkpoint_state)
        except Exception:
            self.checkpoint_state.execution = previous
            self._persistence_failed = True
            raise
        self.execution_state = self._committed_execution_state = new_state
        return raw

    # ------------------------------------------------------------------
    # Start & Continuation Factory Methods
    # ------------------------------------------------------------------

    @classmethod
    def start_new(
        cls,
        *,
        output_base: str | Path,
        scan_dir: str | Path,
        target_url: str,
        checks: Sequence[str],
        intent: pc.StartIntent | Mapping[str, Any],
        mode: pc.Mode = pc.Mode.NORMAL,
        lineage_id: str | None = None,
        scan_id: str | None = None,
        run_id: str | None = None,
        owner_epoch: int = 1,
        budget_limits: Mapping[str, int | float] | None = None,
        capabilities: pc.SpecCapabilities | Mapping[str, Any] | None = None,
        test_value_runtime: Any = None,
        adapter_state: dict[str, Any] | None = None,
        fault_hook: Callable[[str], None] | None = None,
        controller: Any = None,
        acquire_writer_lease: bool = True,
        recording_only: bool = False,
        checkpoint_state: cp.CheckpointState | None = None,
        legacy_history: bool = False,
        recording_source_scan_id: str | None = None,
    ) -> tuple["PhaseRunOwner | None", pc.CommandReceipt | pc.Rejection]:
        """Validate StartIntent(START) and atomically initialize canonical execution state."""
        validated = pc.validate_start_intent(intent, capabilities=capabilities)
        if isinstance(validated, pc.Rejection):
            return None, validated
        if validated.kind != pc.StartIntentKind.START:
            return None, pc.Rejection(
                reason_code="invalid_start_intent",
                message="start_new requires StartIntentKind.START",
            )
        if recording_only and (mode != pc.Mode.NORMAL or validated.execution.depth != pc.Depth.FULL
                               or validated.execution.start_phase != pc.Phase.PREPARE
                               or validated.execution.end_phase != pc.Phase.FINALIZE
                               or any(rule.action != pc.BoundaryAction.AUTO for rule in validated.execution.boundaries)):
            return None, pc.Rejection(reason_code="recording_only_execution_unsupported",
                                      message="recording supports only ordinary Full phase observation")

        base = Path(output_base)
        sdir = Path(scan_dir)
        sdir.mkdir(parents=True, exist_ok=True)
        resolved_scan_id = _validate_safe_id(scan_id or sdir.name, "scan_id")
        resolved_lineage_id = _validate_safe_id(lineage_id or f"lin-{uuid.uuid4().hex[:16]}", "lineage_id")
        resolved_run_id = _validate_safe_id(run_id or f"run-{uuid.uuid4().hex[:16]}", "run_id")

        with (contextlib.nullcontext() if recording_only else _lineage_commit_lock(base, resolved_lineage_id)):
            reconciled = (ReconciledLineageHead(resolved_lineage_id, True) if recording_only
                          else reconcile_lineage_head(base, resolved_lineage_id))
            if not reconciled.reconciled:
                return None, pc.Rejection(
                    reason_code="lineage_head_unreconciled",
                    message=reconciled.unreconciled_reason or "lineage head unreconciled",
                )
            head_facts = (
                pc.LineageHeadFacts(
                    lineage_id=resolved_lineage_id,
                    reconciled=True,
                    latest_head=_state_source_ref(reconciled.head_state) if reconciled.head_state else None,
                    latest_head_status=reconciled.head_state.status if reconciled.head_state else None,
                    existing_receipts=reconciled.receipt_index,
                )
                if (reconciled.head_state is not None or reconciled.receipt_index)
                else None
            )
            elig = pc.evaluate_source_eligibility(validated, None, head_facts)
            if isinstance(elig, pc.Rejection):
                return None, elig
            if elig.is_duplicate_replay and elig.duplicate_receipt is not None:
                return None, elig.duplicate_receipt

            lease: _ActiveWriterLease | None = None
            if acquire_writer_lease:
                lease = (_RecordingWriterLease(sdir) if recording_only
                         else _ActiveWriterLease(base, resolved_lineage_id, owner_epoch))
                if not lease.acquire():
                    return None, pc.Rejection(
                        reason_code="lineage_active_conflict",
                        message="another active writer already owns this lineage",
                    )

            try:
                identity = pc.ExecutionIdentity(
                    scan_id=resolved_scan_id,
                    run_id=resolved_run_id,
                    lineage_id=resolved_lineage_id,
                    owner_epoch=owner_epoch,
                )
                visit_id = f"visit-{uuid.uuid4().hex[:12]}"
                enter_tid = f"tr-{uuid.uuid4().hex[:12]}"
                initial_phase = validated.execution.start_phase
                receipt = pc.CommandReceipt(
                    command_id=validated.command_id,
                    identity=identity,
                    admitted_revision=1,
                    applied_revision=1,
                    state=pc.ReceiptState.APPLIED,
                    reason_code="start_committed",
                    request_fingerprint=pc.command_fingerprint(validated),
                    destination_scan_id=resolved_scan_id,
                    destination_run_id=resolved_run_id,
                )
                visit = pc.PhaseVisit(
                    visit_id=visit_id,
                    identity=identity,
                    phase=initial_phase,
                    entered_revision=1,
                    exited_revision=None,
                    entered_snapshot=pc.SourceRef(
                        scan_id=resolved_scan_id,
                        run_id=resolved_run_id,
                        revision=1,
                        phase_visit_id=visit_id,
                    ),
                    exited_snapshot=None,
                    outcome=pc.PhaseVisitOutcome.ACTIVE,
                    reason_code="start_entered",
                    boundary_decision_ref=None,
                    consumed_artifact_refs=(),
                    produced_artifact_refs=(),
                )
                enter_tr = pc.Transition(
                    transition_id=enter_tid,
                    identity=identity,
                    committed_revision=1,
                    from_visit_id=None,
                    to_visit_id=visit_id,
                    outcome=pc.TransitionOutcome.ENTERED,
                    reason_code="start_entered",
                    boundary_decision_ref=None,
                    artifact_refs=(),
                )
                budget = _default_budget_snapshot(limits=budget_limits, revision=1)
                coverage = _compute_initial_coverage(spec=validated.execution, plan_revision=1, revision=1)
                scan_ctx_art = pc.ArtifactRef(
                    artifact_id=f"art-ctx-{resolved_scan_id}",
                    kind=pc.ArtifactKind.SCAN_CONTEXT,
                    producer=identity,
                    phase_visit_id=visit_id,
                    plan_revision=1,
                    policy_revision="policy-v1",
                    auth_context_id="auth-default",
                    evidence_cursor=f"{resolved_scan_id}:r1",
                    validity=pc.ArtifactValidity.READY,
                )
                exec_state = pc.ExecutionState(
                    schema_version=validated.execution.schema_version,
                    identity=identity,
                    revision=1,
                    plan_revision=1,
                    spec=validated.execution,
                    source=None,
                    inherited_head=None,
                    previous_commit=None,
                    phase=initial_phase,
                    phase_visit_id=visit_id,
                    phase_visits=(visit,),
                    phase_transitions=(enter_tr,),
                    phase_history_provenance=(pc.HistoryProvenance.LEGACY_UNKNOWN
                                              if legacy_history else pc.HistoryProvenance.CANONICAL),
                    status=pc.Status.RUNNING,
                    reason_code=None,
                    resume_cursor=pc.ResumeCursor(
                        phase=initial_phase,
                        phase_visit_id=visit_id,
                        pending_work_ref_ids=(),
                    ),
                    admission_closed=False,
                    control_intent=None,
                    boundary_plan_update=None,
                    pending_confirmation=None,
                    work_refs=(),
                    artifact_refs=(scan_ctx_art,),
                    budget_ref=budget,
                    coverage=coverage,
                    receipts=MappingProxyType({validated.command_id: receipt}),
                )
                cstate = cp.CheckpointState(
                    target_url=output_masks.mask(target_url),
                    checks=list(checks),
                    test_values=(
                        test_value_runtime.snapshot()
                        if test_value_runtime is not None and hasattr(test_value_runtime, "snapshot")
                        else None
                    ),
                )
                if recording_only and checkpoint_state is not None:
                    cstate = checkpoint_state
                owner = cls(
                    output_base=base,
                    scan_dir=sdir,
                    checkpoint_state=cstate,
                    execution_state=exec_state,
                    mode=mode,
                    adapter_state=adapter_state,
                    receipt_index={validated.command_id: receipt},
                    fault_hook=fault_hook,
                    writer_lease=lease,
                    controller=controller,
                    test_value_runtime=test_value_runtime,
                    write_legacy_agent_pointer=mode in (pc.Mode.AGENT, pc.Mode.HYBRID),
                    recording_only=recording_only,
                )
                if recording_only and recording_source_scan_id:
                    owner.recording_source_scan_id = _validate_safe_id(recording_source_scan_id, "source_scan_id")
                owner._persist_locked(exec_state, update_pointer=True)
                return owner, receipt
            except Exception:
                if lease is not None:
                    lease.release()
                raise

    @classmethod
    def _evaluate_source_ingress_locked(
        cls,
        *,
        base: Path,
        sdir: Path,
        lineage_id: str,
        validated: pc.StartIntent,
        target_url: str,
        checks: Sequence[str],
        adapter_supported: bool = True,
        scope_current: bool = True,
        policy_current: bool = True,
        auth_valid: bool = True,
        auth_required: bool = False,
        allow_waiting_for_auth_revalidation: bool = False,
        candidate_estimated_cost: Mapping[str, int | float] | None = None,
        candidate_auto_replay_work_ids: Iterable[str] = (),
        active_writer_conflict_override: bool | None = None,
        allow_interrupted: bool = True,
    ) -> tuple[
        pc.SourceEligibilityResult | pc.Rejection,
        ReconciledLineageHead | None,
        cp.CheckpointState | None,
        pc.ExecutionState | None,
    ]:
        """Evaluate source eligibility strictly under an already-held lineage commit lock."""
        src_cp, src_exec, src_raw, err = _load_checkpoint_execution(sdir)
        if src_raw and src_raw.get("recording_only"):
            return (pc.Rejection(reason_code="recording_only_source",
                                 message="phase recording is not action or accounting evidence"),
                    None, src_cp, src_exec)
        if err is not None or src_cp is None:
            return (
                pc.Rejection(
                    reason_code="artifact_missing" if err == "checkpoint_missing" else "artifact_corrupt",
                    message=f"source checkpoint unavailable: {err}",
                ),
                None,
                src_cp,
                None,
            )
        if src_exec is None or src_raw is None:
            return (
                pc.Rejection(
                    reason_code="unsupported_execution_contract",
                    message="source checkpoint does not carry canonical phase execution state",
                ),
                None,
                src_cp,
                None,
            )
        if src_exec.identity.lineage_id != lineage_id:
            return (
                pc.Rejection(
                    reason_code="identity_mismatch",
                    message="source lineage_id changed before lock acquisition",
                ),
                None,
                src_cp,
                src_exec,
            )

        reconciled = reconcile_lineage_head(base, lineage_id)
        # 書き手の不在は、開始時に作られた lock を実際に取れたときだけ言える。調べられなければ断る側。
        writer_absent = False
        if active_writer_conflict_override is not None:
            active_conflict = bool(active_writer_conflict_override)
        else:
            try:
                active_conflict = _ActiveWriterLease.is_locked_elsewhere(base, lineage_id)
                writer_absent = (allow_interrupted and not active_conflict
                                 and _same_writer_lock(base, lineage_id, reconciled.head_checkpoint))
            except (OSError, PhaseStorageError):
                active_conflict = True
        src_completed, src_sent_unknown = _work_ids_by_state(src_exec)
        compatible = src_cp.is_compatible_with(target_url, list(checks))

        # Derive effective status from canonical execution state (never weaken terminal done).
        src_status = src_exec.status
        evidence_facts = pc.SourceEvidenceFacts(
            source=_state_source_ref(src_exec),
            lineage_id=lineage_id,
            status=src_status,
            adapter_supported=adapter_supported,
            schema_compatible=True,
            source_readable=True,
            target_and_checks_compatible=compatible,
            scope_current=scope_current,
            policy_current=policy_current,
            auth_valid=auth_valid,
            auth_required=auth_required,
            allow_waiting_for_auth_revalidation=allow_waiting_for_auth_revalidation,
            artifact_refs=src_exec.artifact_refs,
            required_artifact_kinds=(),
            evidence_budget=src_exec.budget_ref,
            evidence_completed_work_ids=src_completed,
            evidence_sent_or_unknown_work_ids=src_sent_unknown,
            history_provenance=src_exec.phase_history_provenance,
            snapshot_digest=_compute_state_digest(src_raw),
        )

        head_state = reconciled.head_state
        head_completed, head_sent_unknown = (
            _work_ids_by_state(head_state)
            if head_state is not None
            else (frozenset(), frozenset())
        )
        head_budget = head_state.budget_ref if head_state is not None else None
        # 時間を数える状態のまま書き手が消えたときだけ、保存後の分を足す。
        if writer_absent and head_state is not None and head_state.status in (pc.Status.RUNNING, pc.Status.STOPPING):
            head_budget = _charge_interrupted_time(head_budget, reconciled.head_checkpoint.updated_at)
        intent = head_state.control_intent if head_state is not None else None
        latest_head_facts = pc.LineageHeadFacts(
            lineage_id=lineage_id,
            reconciled=reconciled.reconciled,
            latest_head=_state_source_ref(head_state) if head_state is not None else None,
            latest_head_status=head_state.status if head_state is not None else None,
            latest_head_digest=(reconciled.pointer or {}).get("digest"),
            unreconciled_reason=reconciled.unreconciled_reason,
            conflicting_heads=reconciled.conflicting_heads,
            active_writer_conflict=active_conflict,
            ancestor_chain=reconciled.ancestor_chain,
            head_budget=head_budget,
            writer_absent=writer_absent,
            head_control_kind=intent.kind if intent is not None else None,
            head_confirmation=head_state.pending_confirmation if head_state is not None else None,
            candidate_estimated_cost=MappingProxyType(dict(candidate_estimated_cost or {})),
            head_completed_work_ids=head_completed,
            head_sent_or_unknown_work_ids=head_sent_unknown,
            candidate_auto_replay_work_ids=frozenset(str(x) for x in candidate_auto_replay_work_ids),
            head_history_provenance=(
                head_state.phase_history_provenance
                if head_state is not None
                else pc.HistoryProvenance.CANONICAL
            ),
            existing_receipts=reconciled.receipt_index,
        )
        result = pc.evaluate_source_eligibility(validated, evidence_facts, latest_head_facts)
        return result, reconciled, src_cp, src_exec

    @classmethod
    def evaluate_source_ingress(
        cls,
        *,
        output_base: str | Path,
        source_dir: str | Path,
        intent: pc.StartIntent | Mapping[str, Any],
        target_url: str,
        checks: Sequence[str],
        adapter_supported: bool = True,
        scope_current: bool = True,
        policy_current: bool = True,
        auth_valid: bool = True,
        auth_required: bool = False,
        allow_waiting_for_auth_revalidation: bool = False,
        candidate_estimated_cost: Mapping[str, int | float] | None = None,
        candidate_auto_replay_work_ids: Iterable[str] = (),
        active_writer_conflict_override: bool | None = None,
        capabilities: pc.SpecCapabilities | Mapping[str, Any] | None = None,
    ) -> tuple[
        pc.SourceEligibilityResult | pc.Rejection,
        ReconciledLineageHead | None,
        cp.CheckpointState | None,
        pc.ExecutionState | None,
    ]:
        """Evaluate source eligibility against reconciled lineage head and canonical source."""
        validated = pc.validate_start_intent(intent, capabilities=capabilities)
        if isinstance(validated, pc.Rejection):
            return validated, None, None, None
        if validated.kind == pc.StartIntentKind.START:
            return (
                pc.Rejection(
                    reason_code="invalid_start_intent",
                    message="evaluate_source_ingress requires checkpoint_resume or phase_rerun",
                ),
                None,
                None,
                None,
            )

        base = Path(output_base)
        sdir = Path(source_dir)
        src_cp, src_exec, src_raw, err = _load_checkpoint_execution(sdir)
        if err is not None or src_cp is None:
            return (
                pc.Rejection(
                    reason_code="artifact_missing" if err == "checkpoint_missing" else "artifact_corrupt",
                    message=f"source checkpoint unavailable: {err}",
                ),
                None,
                src_cp,
                None,
            )
        if src_exec is None or src_raw is None:
            return (
                pc.Rejection(
                    reason_code="unsupported_execution_contract",
                    message="source checkpoint does not carry canonical phase execution state",
                ),
                None,
                src_cp,
                None,
            )

        lineage_id = src_exec.identity.lineage_id
        with _lineage_commit_lock(base, lineage_id):
            return cls._evaluate_source_ingress_locked(
                base=base,
                sdir=sdir,
                lineage_id=lineage_id,
                validated=validated,
                target_url=target_url,
                checks=checks,
                adapter_supported=adapter_supported,
                scope_current=scope_current,
                policy_current=policy_current,
                auth_valid=auth_valid,
                auth_required=auth_required,
                allow_waiting_for_auth_revalidation=allow_waiting_for_auth_revalidation,
                candidate_estimated_cost=candidate_estimated_cost,
                candidate_auto_replay_work_ids=candidate_auto_replay_work_ids,
                active_writer_conflict_override=active_writer_conflict_override,
            )

    @classmethod
    def open_continuation(
        cls,
        *,
        output_base: str | Path,
        source_dir: str | Path,
        new_scan_dir: str | Path,
        target_url: str,
        checks: Sequence[str],
        intent: pc.StartIntent | Mapping[str, Any],
        mode: pc.Mode = pc.Mode.NORMAL,
        scan_id: str | None = None,
        run_id: str | None = None,
        adapter_supported: bool = True,
        scope_current: bool = True,
        policy_current: bool = True,
        auth_valid: bool = True,
        auth_required: bool = False,
        allow_waiting_for_auth_revalidation: bool = False,
        candidate_estimated_cost: Mapping[str, int | float] | None = None,
        candidate_auto_replay_work_ids: Iterable[str] = (),
        active_writer_conflict_override: bool | None = None,
        capabilities: pc.SpecCapabilities | Mapping[str, Any] | None = None,
        test_value_runtime: Any = None,
        fault_hook: Callable[[str], None] | None = None,
        controller: Any = None,
        acquire_writer_lease: bool = True,
        recording_only: bool = False,
        supported_resume_phases: frozenset[pc.Phase] | None = None,
    ) -> tuple["PhaseRunOwner | None", pc.CommandReceipt | pc.Rejection]:
        """Atomically create a continuation (checkpoint_resume or phase_rerun) from a committed source.

        All source eligibility, lineage head reconciliation, duplicate receipt checks, and
        inherited state derivation (budget, work refs, artifacts, frozen test_values) are
        evaluated strictly inside the exclusive lineage commit lock.
        """
        if recording_only:
            return None, pc.Rejection(reason_code="recording_only_source",
                                      message="start a fresh recording without inherited phase history")

        validated = pc.validate_start_intent(intent, capabilities=capabilities)
        if isinstance(validated, pc.Rejection):
            return None, validated
        if validated.kind == pc.StartIntentKind.START:
            return None, pc.Rejection(
                reason_code="invalid_start_intent",
                message="open_continuation requires checkpoint_resume or phase_rerun",
            )
        base = Path(output_base)
        sdir = Path(source_dir)
        dest_dir = Path(new_scan_dir)

        # Preliminary read only discovers lineage_id for lock acquisition; no eligibility
        # or inherited state from this read is trusted after the lock is acquired.
        pre_cp, pre_exec, pre_raw, pre_err = _load_checkpoint_execution(sdir)
        if pre_err is not None or pre_cp is None:
            return None, pc.Rejection(
                reason_code="artifact_missing" if pre_err == "checkpoint_missing" else "artifact_corrupt",
                message=f"source checkpoint unavailable: {pre_err}",
            )
        if pre_exec is None or pre_raw is None:
            return None, pc.Rejection(
                reason_code="unsupported_execution_contract",
                message="source checkpoint does not carry canonical phase execution state",
            )
        if pre_raw.get("recording_only"):
            return None, pc.Rejection(reason_code="recording_only_source",
                                      message="recording history cannot supply continuation evidence")
        lineage_id = pre_exec.identity.lineage_id

        if fault_hook is not None:
            fault_hook("before_continuation_lock")

        with _lineage_commit_lock(base, lineage_id):
            elig, reconciled, src_cp, src_exec = cls._evaluate_source_ingress_locked(
                base=base,
                sdir=sdir,
                lineage_id=lineage_id,
                validated=validated,
                target_url=target_url,
                checks=checks,
                adapter_supported=adapter_supported,
                scope_current=scope_current,
                policy_current=policy_current,
                auth_valid=auth_valid,
                auth_required=auth_required,
                allow_waiting_for_auth_revalidation=allow_waiting_for_auth_revalidation,
                candidate_estimated_cost=candidate_estimated_cost,
                candidate_auto_replay_work_ids=candidate_auto_replay_work_ids,
                active_writer_conflict_override=active_writer_conflict_override,
                allow_interrupted=acquire_writer_lease,  # lease を取らない続きは中断を引き取れない
            )
            if isinstance(elig, pc.Rejection):
                return None, elig
            if elig.is_duplicate_replay and elig.duplicate_receipt is not None:
                return None, elig.duplicate_receipt
            if (
                reconciled is None
                or not reconciled.reconciled
                or reconciled.head_state is None
                or reconciled.head_checkpoint is None
                or src_exec is None
            ):
                return None, pc.Rejection(
                    reason_code="lineage_head_unreconciled",
                    message=(reconciled.unreconciled_reason if reconciled else None) or "cannot continue without reconciled lineage head",
                )
            head_state = reconciled.head_state
            head_cp = reconciled.head_checkpoint
            restore_phase = (validated.rerun_phase if validated.kind == pc.StartIntentKind.PHASE_RERUN
                             else head_state.phase)
            bounded_restart = (restore_phase == pc.Phase.FINALIZE
                               and head_state.spec.depth != pc.Depth.FULL
                               and validated.execution.depth != pc.Depth.FULL)
            if (supported_resume_phases is not None
                    and restore_phase not in supported_resume_phases and not bounded_restart):
                return None, pc.Rejection(reason_code="artifact_missing",
                                          message="driver cannot restore artifacts for the continuation phase")
            fp = pc.command_fingerprint(validated)

            next_epoch = head_state.identity.owner_epoch + 1
            lease: _ActiveWriterLease | None = None
            if acquire_writer_lease:
                lease = _ActiveWriterLease(base, lineage_id, next_epoch)
                if not lease.acquire():
                    return None, pc.Rejection(
                        reason_code="lineage_active_conflict",
                        message="another active writer already owns this lineage",
                    )

            try:
                dest_dir.mkdir(parents=True, exist_ok=True)
                resolved_scan_id = _validate_safe_id(scan_id or dest_dir.name, "scan_id")
                resolved_run_id = _validate_safe_id(run_id or f"run-{uuid.uuid4().hex[:16]}", "run_id")
                identity = pc.ExecutionIdentity(
                    scan_id=resolved_scan_id,
                    run_id=resolved_run_id,
                    lineage_id=lineage_id,
                    owner_epoch=next_epoch,
                )
                next_phase = (
                    validated.rerun_phase
                    if validated.kind == pc.StartIntentKind.PHASE_RERUN and validated.rerun_phase is not None
                    else (
                        head_state.resume_cursor.phase
                        if head_state.resume_cursor is not None
                        else validated.execution.start_phase
                    )
                )
                next_visit_id = f"visit-{uuid.uuid4().hex[:12]}"
                resumed_tid = f"tr-{uuid.uuid4().hex[:12]}"
                enter_tid = f"tr-{uuid.uuid4().hex[:12]}"
                close_tid = f"tr-{uuid.uuid4().hex[:12]}"
                reconciled_visits_res = pc.reconcile_continuation_visits(
                    head_state.phase_visits,
                    head_state.phase_transitions,
                    successor_identity=identity,
                    successor_revision=1,
                    next_phase=next_phase,
                    next_visit_id=next_visit_id,
                    resumed_transition_id=resumed_tid,
                    enter_transition_id=enter_tid,
                    closure_outcome=pc.PhaseVisitOutcome.PARTIAL,
                    closure_reason_code="interrupted_before_continuation",
                    closure_transition_id=close_tid,
                )
                if isinstance(reconciled_visits_res, pc.Rejection):
                    if lease is not None:
                        lease.release()
                    return None, reconciled_visits_res
                new_visits, new_transitions = reconciled_visits_res

                # Inherit cumulative budget, completed work refs, and unknown work refs ONCE from latest head.
                # やり直し（phase_rerun）は完了の印を引き継がない（済みとして黙って飛ばさない）。
                rerun = validated.kind == pc.StartIntentKind.PHASE_RERUN
                head_budget = elig.inherited_budget or head_state.budget_ref
                used, reserved = dict(head_budget.used), dict(head_budget.reserved)
                # 並行数は現在値。送ったか不明な予約（reserved）は戻さない。
                used["concurrency"] = reserved["concurrency"] = 0
                inherited_budget = replace(head_budget, used=used, reserved=reserved, as_of_revision=1)
                inherited_work_refs = tuple(w for w in head_state.work_refs
                                            if not (rerun and w.state == pc.WorkState.COMPLETE))
                inherited_artifacts = tuple(elig.reused_artifact_refs or head_state.artifact_refs)
                next_plan_rev = head_state.plan_revision + 1
                coverage = _compute_initial_coverage(
                    spec=validated.execution,
                    plan_revision=next_plan_rev,
                    revision=1,
                    work_refs=inherited_work_refs,
                    frontier=head_state.coverage.frontier,
                )
                initial_status = (
                    pc.Status.WAITING_FOR_HUMAN
                    if elig.requires_human_auth_revalidation
                    else pc.Status.RUNNING
                )
                receipt = pc.CommandReceipt(
                    command_id=validated.command_id,
                    identity=identity,
                    admitted_revision=1,
                    applied_revision=1,
                    state=pc.ReceiptState.APPLIED,
                    reason_code="continuation_committed",
                    request_fingerprint=fp,
                    destination_scan_id=resolved_scan_id,
                    destination_run_id=resolved_run_id,
                )
                merged_receipts = dict(reconciled.receipt_index)
                merged_receipts[validated.command_id] = receipt

                exec_state = pc.ExecutionState(
                    schema_version=validated.execution.schema_version,
                    identity=identity,
                    revision=1,
                    plan_revision=next_plan_rev,
                    spec=validated.execution,
                    source=elig.evidence_source,
                    inherited_head=elig.inherited_head,
                    previous_commit=elig.previous_commit,
                    phase=next_phase,
                    phase_visit_id=next_visit_id,
                    phase_visits=new_visits,
                    phase_transitions=new_transitions,
                    phase_history_provenance=elig.inherited_history_provenance,
                    status=initial_status,
                    reason_code="auth_revalidation_required" if elig.requires_human_auth_revalidation else None,
                    resume_cursor=pc.ResumeCursor(
                        phase=next_phase,
                        phase_visit_id=next_visit_id,
                        pending_work_ref_ids=(
                            head_state.resume_cursor.pending_work_ref_ids
                            if head_state.resume_cursor is not None and not rerun
                            else ()
                        ),
                    ),
                    admission_closed=bool(elig.requires_human_auth_revalidation),
                    control_intent=None,
                    boundary_plan_update=None,
                    pending_confirmation=None,
                    work_refs=inherited_work_refs,
                    artifact_refs=inherited_artifacts,
                    budget_ref=inherited_budget,
                    coverage=coverage,
                    receipts=MappingProxyType(merged_receipts),
                )

                # Carry forward canonical checkpoint state (including frozen V1 test_values!) from head.
                # やり直しは使用数・飛ばす指定・正常値だけを持ち越し、進捗と検出は新しい検査で作る。
                dest_cp = (cp.CheckpointState(user_skipped=copy.deepcopy(head_cp.user_skipped),
                                              llm_usage=copy.deepcopy(head_cp.llm_usage))
                           if rerun else cp.CheckpointState.from_dict(copy.deepcopy(head_cp.to_dict())))
                dest_cp.payload_catalog = copy.deepcopy(head_cp.payload_catalog)  # やり直しも同じ検査値
                dest_cp.target_url = output_masks.mask(target_url)
                dest_cp.checks = list(checks)
                if test_value_runtime is not None and hasattr(test_value_runtime, "snapshot"):
                    dest_cp.test_values = test_value_runtime.snapshot()
                elif head_cp.test_values is not None:
                    dest_cp.test_values = copy.deepcopy(head_cp.test_values)
                dest_adapter = (copy.deepcopy(head_cp.adapter_state)
                                if not rerun and isinstance(head_cp.adapter_state, dict) else {})

                owner = cls(
                    output_base=base,
                    scan_dir=dest_dir,
                    checkpoint_state=dest_cp,
                    execution_state=exec_state,
                    mode=mode,
                    adapter_state=dest_adapter,
                    receipt_index=merged_receipts,
                    fault_hook=fault_hook,
                    writer_lease=lease,
                    controller=controller,
                    test_value_runtime=test_value_runtime,
                    write_legacy_agent_pointer=mode in (pc.Mode.AGENT, pc.Mode.HYBRID),
                )
                owner._persist_locked(exec_state, update_pointer=True)
                return owner, receipt
            except Exception:
                if lease is not None:
                    lease.release()
                raise

    # ------------------------------------------------------------------
    # Command Application (CAS + Owner Epoch + Duplicate-Before-Stale)
    # ------------------------------------------------------------------

    def _default_guard_facts(self, override: pc.GuardFacts | None = None) -> pc.GuardFacts:
        if override is not None:
            return override
        if self.fact_provider is not None and not self.recording_only:
            raw = self.fact_provider("", "", "")  # 空の URL は検査対象そのもの
            block = self._budget_block()
            if block == "concurrency_limit_reached":
                # 同時実行の枠は使い切る予算ではない。境界や command は進め、枠は送信ごとに確かめる。
                block = None
            return self._guard_facts(
                {key: bool(raw.get(key)) for key in SEND_FACTS},
                budget_available=block is None, revisit_budget_available=block is None,
                preapproved_for_auto=bool(raw.get("explicit_approval_covers")))
        return pc.GuardFacts(
            current_owner_epoch=self.owner_epoch,
            now_utc=time.time(),
            now_monotonic=time.monotonic(),
            in_flight_actions=self.in_flight_count,
            local_save_succeeded=not self._persistence_failed,
        )

    def apply_command(
        self,
        command,
        *,
        guard_facts: pc.GuardFacts | None = None,
    ) -> tuple[pc.CommandReceipt | pc.Rejection, pc.ExecutionState]:
        if self.recording_only:
            return (pc.Rejection(reason_code="recording_only_commands_unsupported",
                                 message="recording does not accept execution commands"),
                    self.execution_state)
        return self._apply_command(command, guard_facts=guard_facts)

    def apply_operator_command(self, command, *, principal: str):
        """操作者の command を適用する（HTTP・WS・CLI の共通口）。保存に失敗したら送信を閉じる。"""
        with self._dispatch_lock:
            if self.recording_only:
                return self.apply_command(command)
            try:
                if self._closed or self._persistence_failed:
                    return self._replay_only(command)
                if refusal := self._refuse_new_command(command):
                    return refusal, self.execution_state
                extra: dict[str, str] = {}
                pending = self.execution_state.pending_confirmation
                if (getattr(command, "kind", None) == pc.ControlCommandKind.CONFIRM_BOUNDARY
                        and pending is not None and pending.from_phase != pending.to_phase):
                    # 区切りをまたぐ承認は、次の訪問への遷移まで同じ保存で確定する。
                    extra = {"next_visit_id": f"visit-{uuid.uuid4().hex[:12]}",
                             "exit_transition_id": f"tr-{uuid.uuid4().hex[:12]}",
                             "enter_transition_id": f"tr-{uuid.uuid4().hex[:12]}"}
                facts = replace(self._default_guard_facts(), decided_by=principal, **extra)
                return self.apply_command(command, guard_facts=facts)
            except Exception as exc:
                _LOG.warning("phase command was not persisted: %s", type(exc).__name__)
                self._persistence_failed = True
                self._close_admission("persistence_failed")
                return pc.Rejection("phase_storage_unavailable", "storage unavailable"), self.execution_state

    def _refuse_new_command(self, command) -> pc.Rejection | None:
        """新しい操作を receipt に残す前の上限。同じ ID の照合は reducer が先に扱う。"""
        state = self.execution_state
        if command.command_id in state.receipts:
            return None
        if isinstance(command, pc.BoundaryPlanUpdate) and command.boundary_action == pc.BoundaryAction.CONFIRM:
            from .phase_settings import confirm_phases, CONFIRM_UNSUPPORTED
            if state.phase not in confirm_phases(state.spec.depth, state.spec.end_phase):
                return pc.Rejection(CONFIRM_UNSUPPORTED, "the scan cannot wait for this confirmation",
                                    details={"field": f"boundaries.{state.phase.value}"})
        kinds = pc.ControlCommandKind
        kind = command.kind
        intent = state.control_intent.kind if state.control_intent else None
        stopping = (kinds.STOP_AT_SAFE_BOUNDARY, kinds.CANCEL)
        if ((kind == kinds.CANCEL and intent == kinds.CANCEL)
                or (kind == kinds.STOP_AT_SAFE_BOUNDARY and intent in stopping)):
            return pc.Rejection("invalid_transition", "the same intent is already active")
        if kind == kinds.CANCEL:
            return None  # まだ効いていない取消は、件数で断らない
        limit = pc.MAX_OPERATOR_RECEIPTS
        if kind in (kinds.STOP_AT_SAFE_BOUNDARY, kinds.REFUSE_BOUNDARY):
            limit += pc.RESERVED_STOP_RECEIPTS
        if len(pc.operator_receipts(state)) >= limit:
            return pc.Rejection("command_capacity_exhausted", "too many commands")
        return None

    def cancel_for_abort(self, principal: str) -> None:
        """画面・キー入力の中止を型付きの cancel にもする。呼び出し側の中止はこれに依存しない。"""
        self._abort_requested = True  # 保存できなくても、確認待ちは不承認で終える
        try:
            with self._dispatch_lock:
                if self.execution_state.status not in pc.TERMINAL_STATUSES:
                    self.apply_operator_command(pc.ControlCommand(
                        command_id=f"abort-{uuid.uuid4().hex}", identity=self.identity,
                        expected_revision=self.revision, kind=pc.ControlCommandKind.CANCEL),
                        principal=principal)
        except Exception as exc:
            _LOG.warning("abort was not recorded: %s", type(exc).__name__)
        finally:
            self._notify_state_waiters()

    def _replay_only(self, command):
        """閉じた・保存に失敗した owner は、受理済みの同じ ID の照合だけを返し、何も適用しない。"""
        state = self.execution_state
        saved = state.receipts.get(command.command_id)
        if saved is None and self._persistence_failed:
            # ACK 前に落ちた保存は snapshot 側にだけ残ることがある。
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                recovered = reconcile_lineage_head(self.output_base, self.lineage_id)
            head = recovered.head_state
            if recovered.reconciled and head is not None and head.identity == self.identity:
                state, saved = head, head.receipts.get(command.command_id)
        if saved is None:
            reason = "phase_storage_unavailable" if self._persistence_failed else "invalid_transition"
            return pc.Rejection(reason, "execution does not accept commands"), self.execution_state
        if saved.request_fingerprint != pc.command_fingerprint(command):
            return pc.Rejection("command_id_conflict", "request conflict"), state
        return saved, state

    def _has_finite_depth_bounds(self) -> bool:
        lim = self.execution_state.budget_ref.limits
        for key in ("target_requests", "active_seconds", "work_steps", "concurrency"):
            val = lim.get(key)
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val) or val <= 0:
                return False
        return True

    def _apply_command(
        self,
        command: (
            pc.ControlCommand
            | pc.BoundaryPlanUpdate
            | pc.ContinueWithDepthCommand
            | pc.BoundaryReachedCommand
            | pc.OpenPlanConfirmationCommand
            | pc.ExpireConfirmationCommand
            | pc.CloseToFinalizeCommand
            | pc.CompleteFinalizeCommand
            | Mapping[str, Any]
        ),
        *,
        guard_facts: pc.GuardFacts | None = None,
    ) -> tuple[pc.CommandReceipt | pc.Rejection, pc.ExecutionState]:
        """Apply a typed command atomically under dispatch and lineage locks with CAS and duplicate receipts."""
        if self.recording_only:
            with self._dispatch_lock:
                delta = pc.reduce_command(self.execution_state, command, self._default_guard_facts(guard_facts))
                if isinstance(delta, pc.Rejection):
                    return delta, self.execution_state
                self._persist_recording(pc.apply_state_delta(self.execution_state, delta))
                return delta.receipt, self.execution_state
        # Lock order invariant: always acquire self._dispatch_lock before _lineage_commit_lock.
        with self._dispatch_lock:
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current(require_state_parity=False)
                if not head_ok:
                    rej_code = "identity_mismatch" if head_reason == "identity_mismatch" else "lineage_head_unreconciled"
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code=head_reason,
                    )
                    self._sync_controller_fence()
                    return (
                        pc.Rejection(
                            reason_code=rej_code,
                            message=head_reason,
                        ),
                        self.execution_state,
                    )
                if self._persistence_failed:
                    return (
                        pc.Rejection(reason_code="persistence_failed", message="durable persistence previously failed"),
                        self.execution_state,
                    )
                disk_cp, disk_state, _, disk_err = _load_checkpoint_execution(self.scan_dir)
                if disk_err is not None or disk_cp is None or disk_state is None:
                    return (
                        pc.Rejection(
                            reason_code="head_snapshot_corrupt",
                            message=disk_err or "checkpoint unavailable",
                        ),
                        self.execution_state,
                    )
                if disk_state.revision < self.execution_state.revision:
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code="head_revision_mismatch",
                    )
                    self._sync_controller_fence()
                    return (
                        pc.Rejection(
                            reason_code="lineage_head_unreconciled",
                            message="head_revision_mismatch",
                        ),
                        self.execution_state,
                    )
                if disk_state.revision > self.execution_state.revision:
                    self.execution_state = disk_state
                    completed, sent_or_unknown = _work_ids_by_state(disk_state)
                    self._completed_work_ids.update(completed)
                    self._unknown_work_ids.update(sent_or_unknown)
                    for cid, rec in disk_state.receipts.items():
                        self._receipt_index[str(cid)] = rec
                    self._sync_controller_fence()
                elif (
                    disk_state.status != self.execution_state.status
                    or disk_state.phase_visit_id != self.execution_state.phase_visit_id
                    or (disk_state.admission_closed and not self.execution_state.admission_closed)
                    or (
                        disk_state.control_intent is not None
                        and self.execution_state.control_intent != disk_state.control_intent
                    )
                ):
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code="head_fence_mismatch",
                    )
                    self._sync_controller_fence()
                    return (
                        pc.Rejection(
                            reason_code="lineage_head_unreconciled",
                            message="head_fence_mismatch",
                        ),
                        self.execution_state,
                    )

                facts = self._default_guard_facts(guard_facts)
                is_depth_cmd = isinstance(command, pc.ContinueWithDepthCommand) or (
                    isinstance(command, Mapping)
                    and command.get("kind") in (
                        pc.ControlCommandKind.CONTINUE_WITH_DEPTH,
                        pc.ControlCommandKind.CONTINUE_WITH_DEPTH.value,
                    )
                )
                if is_depth_cmd:
                    # 実行中の実 in-flight 件数と有限上限は override より常に優先して guard する。
                    bounds_ok = bool(facts.depth_bounds_finite_positive and self._has_finite_depth_bounds())
                    facts = replace(
                        facts,
                        in_flight_actions=max(facts.in_flight_actions, self.in_flight_count),
                        depth_bounds_finite_positive=bounds_ok,
                    )
                delta_or_rej = pc.reduce_command(self.execution_state, command, facts)
                if isinstance(delta_or_rej, pc.Rejection):
                    return delta_or_rej, self.execution_state
                if delta_or_rej.is_duplicate_replay:
                    return delta_or_rej.receipt, self.execution_state

                prev_state = self.execution_state
                next_state = pc.apply_state_delta(prev_state, delta_or_rej)
                if next_state.phase != prev_state.phase and next_state.phase != pc.Phase.FINALIZE:
                    exited = next((v for v in delta_or_rej.updated_visits if v.visit_id == prev_state.phase_visit_id), None)
                    interrupted = exited is not None and exited.outcome != pc.PhaseVisitOutcome.COMPLETED
                    next_state = self._attach_transition_artifact(
                        next_state,
                        from_phase=prev_state.phase,
                        from_visit_id=prev_state.phase_visit_id,
                        to_phase=next_state.phase,
                        interrupted=interrupted,
                    )
                if delta_or_rej.next_spec is not None:
                    cov = pc.compute_coverage_view(
                        plan_revision=next_state.plan_revision,
                        as_of_revision=next_state.revision,
                        requested_depth=next_state.spec.depth,
                        work_refs=next_state.work_refs,
                        frontier=next_state.coverage.frontier,
                        known_required_unknown=next_state.coverage.known_required_count is None,
                        gap_refs=next_state.coverage.gap_refs,
                        current_work_refs=next_state.coverage.current_work_refs,
                        next_work_refs=next_state.coverage.next_work_refs,
                    )
                    if not isinstance(cov, pc.Rejection):
                        next_state = replace(next_state, coverage=cov)
                self._persist_locked(next_state, update_pointer=True)
                return delta_or_rej.receipt, self.execution_state

    def persist_adapter_state(self, adapter_key: str, data: Mapping[str, Any]) -> bool:
        """Persist adapter-specific state inside canonical checkpoint.json (never a second writer)."""
        safe_key = _validate_safe_id(adapter_key, "adapter_key")
        with self._dispatch_lock:
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if not head_ok:
                    self._persistence_failed = True
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code=head_reason,
                    )
                    self._sync_controller_fence()
                    return False
                prev = copy.deepcopy(self.adapter_state)
                self.adapter_state[safe_key] = sanitize_execution_metadata(dict(data))
                try:
                    self._persist_locked(self.execution_state, update_pointer=True)
                    return True
                except Exception:
                    self.adapter_state = prev
                    self._persistence_failed = True
                    self._sync_controller_fence()
                    return False

    def sync_checkpoint_fields(self, checkpoint_state: cp.CheckpointState | None = None) -> bool:
        """Persist updated checkpoint progress through the single canonical owner."""
        if self.recording_only:
            if checkpoint_state is not None:
                self.checkpoint_state = checkpoint_state
            cp.save_checkpoint(self.scan_dir, self.checkpoint_state)
            return True
        with self._dispatch_lock:
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if not head_ok:
                    self._persistence_failed = True
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code=head_reason,
                    )
                    self._sync_controller_fence()
                    return False
                if checkpoint_state is not None and checkpoint_state is not self.checkpoint_state:
                    self.checkpoint_state.completed_units = set(checkpoint_state.completed_units)
                    self.checkpoint_state.findings = list(checkpoint_state.findings)
                    self.checkpoint_state.scan_matrix = list(checkpoint_state.scan_matrix)
                    self.checkpoint_state.reached_urls = list(checkpoint_state.reached_urls)
                    self.checkpoint_state.http_status_counts = dict(checkpoint_state.http_status_counts)
                    self.checkpoint_state.attempt_ledger = copy.deepcopy(checkpoint_state.attempt_ledger)
                    self.checkpoint_state.truncation_counts = dict(checkpoint_state.truncation_counts)
                    self.checkpoint_state.exhausted_truncations = set(checkpoint_state.exhausted_truncations)
                    self.checkpoint_state.candidate_snapshots = copy.deepcopy(checkpoint_state.candidate_snapshots)
                    self.checkpoint_state.legacy_candidate_unknown = set(checkpoint_state.legacy_candidate_unknown)
                    self.checkpoint_state.unrecovered_baseline = set(checkpoint_state.unrecovered_baseline)
                    self.checkpoint_state.payload_fingerprints = copy.deepcopy(checkpoint_state.payload_fingerprints)
                    self.checkpoint_state.user_skipped = list(checkpoint_state.user_skipped)
                    self.checkpoint_state.llm_usage = dict(checkpoint_state.llm_usage)
                    if checkpoint_state.test_values is not None:
                        self.checkpoint_state.test_values = copy.deepcopy(checkpoint_state.test_values)
                try:
                    self._persist_locked(self.execution_state, update_pointer=True)
                    return True
                except Exception:
                    self._persistence_failed = True
                    self._sync_controller_fence()
                    return False

    # ------------------------------------------------------------------
    # Unit C: Action Admission, Transport Fence, and Settlement
    # ------------------------------------------------------------------

    def _upsert_work_ref(self, state: pc.ExecutionState, work_ref: pc.WorkRef) -> pc.ExecutionState:
        existing = list(state.work_refs)
        replaced = False
        for idx, item in enumerate(existing):
            if item.logical_id == work_ref.logical_id:
                existing[idx] = work_ref
                replaced = True
                break
        if not replaced:
            existing.append(work_ref)
        new_work_refs = tuple(existing)
        new_cov = _compute_initial_coverage(
            spec=state.spec,
            plan_revision=state.plan_revision,
            revision=state.revision,
            work_refs=new_work_refs,
            frontier=state.coverage.frontier,
            known_required_unknown=state.coverage.known_required_count is None,
            gap_refs=state.coverage.gap_refs,
        )
        return replace(state, work_refs=new_work_refs, coverage=new_cov)

    def _check_durable_head_owner_current(self, *, require_state_parity: bool = True) -> tuple[bool, str]:
        """Validate the exact durable head without invoking crash-repair reconciliation.

        Callers hold the exclusive lineage lock. A pointer/snapshot mismatch is
        evidence that must remain untouched; only explicit ``reconcile_lineage_head``
        calls at start/continuation recovery may repair its documented crash windows.
        When ``require_state_parity`` is True (default for admission and non-command
        persistence), also enforces parity between the durable snapshot's revision/fence
        state and in-memory ``self.execution_state`` so a stale owner can never roll
        back a durably committed pause/cancel or bypass its fence.
        """
        head_path = _lineage_head_path(self.output_base, self.lineage_id)
        if not head_path.is_file():
            return False, "head_pointer_missing"
        try:
            _ensure_not_symlink(head_path)
            raw_ptr = json.loads(head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, PhaseStorageError):
            return False, "corrupt_head_pointer"
        if (
            not isinstance(raw_ptr, dict)
            or raw_ptr.get("schema_version") != HEAD_POINTER_SCHEMA_VERSION
            or raw_ptr.get("lineage_id") != self.lineage_id
        ):
            return False, "corrupt_head_pointer"
        rel = raw_ptr.get("checkpoint_relpath")
        if not isinstance(rel, str) or not rel or ".." in rel or rel.startswith("/"):
            return False, "corrupt_head_pointer"
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
            return False, "corrupt_head_pointer"
        base = self.output_base.resolve()
        snap_candidate = self.output_base
        try:
            for part in rel_path.parts:
                snap_candidate = snap_candidate / part
                _ensure_not_symlink(snap_candidate)
        except PhaseStorageError:
            return False, "corrupt_head_pointer"
        snap_dir = snap_candidate.resolve()
        try:
            snap_dir.relative_to(base)
        except ValueError:
            return False, "corrupt_head_pointer"
        snap_cp, snap_state, snap_raw, err = _load_checkpoint_execution(snap_dir)
        if err is not None or snap_cp is None or snap_state is None or snap_raw is None:
            return False, "head_snapshot_missing" if err == "checkpoint_missing" else "head_snapshot_corrupt"
        ptr_revision = raw_ptr.get("revision")
        if isinstance(ptr_revision, bool) or not isinstance(ptr_revision, int) or ptr_revision < 1:
            return False, "corrupt_head_pointer"
        ptr_epoch = raw_ptr.get("owner_epoch")
        if isinstance(ptr_epoch, bool) or not isinstance(ptr_epoch, int) or ptr_epoch < 1:
            return False, "corrupt_head_pointer"
        if snap_state.revision != ptr_revision:
            return False, "head_revision_mismatch"
        if raw_ptr.get("digest") != _compute_state_digest(snap_raw):
            return False, "head_digest_mismatch"
        if (
            snap_state.identity.lineage_id != self.lineage_id
            or snap_state.identity.scan_id != raw_ptr.get("scan_id")
            or snap_state.identity.run_id != raw_ptr.get("run_id")
            or snap_state.identity.owner_epoch != raw_ptr.get("owner_epoch")
            or snap_state.phase_visit_id != raw_ptr.get("phase_visit_id")
            or snap_state.status.value != raw_ptr.get("status")
        ):
            return False, "head_identity_mismatch"
        if (
            raw_ptr.get("lineage_id") != self.lineage_id
            or raw_ptr.get("scan_id") != self.identity.scan_id
            or raw_ptr.get("run_id") != self.identity.run_id
            or raw_ptr.get("owner_epoch") != self.owner_epoch
        ):
            return False, "identity_mismatch"
        if snap_dir != self.scan_dir.resolve():
            return False, "identity_mismatch"
        if require_state_parity:
            mem_state = self.execution_state
            if snap_state.revision != mem_state.revision:
                return False, "head_revision_mismatch"
            if (
                snap_state.status != mem_state.status
                or snap_state.phase_visit_id != mem_state.phase_visit_id
                or (snap_state.admission_closed and not mem_state.admission_closed)
                or (
                    snap_state.control_intent is not None
                    and mem_state.control_intent != snap_state.control_intent
                )
            ):
                return False, "head_fence_mismatch"
        return True, ""

    def admit_action(
        self,
        work_ref: pc.WorkRef,
        *,
        guard_facts: pc.GuardFacts | None = None,
        persist_intent: bool = True,
        reject_completed: bool = False,
    ) -> pc.ActionDecision:
        """Evaluate action admission against phase_contract, durable head owner, and persist send-intent before transport.

        If pre-send persistence fails or this owner is stale relative to the durable lineage head,
        closes admission fail-closed and returns allowed=False so the transport layer sends 0 requests.
        """
        if self.recording_only:
            return pc.ActionDecision(allowed=True)
        with self._dispatch_lock:
            if self._persistence_failed:
                return pc.ActionDecision(allowed=False, reason_code="persistence_failed")
            if work_ref.logical_id in self._unknown_work_ids:
                return pc.ActionDecision(
                    allowed=False,
                    reason_code="unknown_outcome_blocks_auto_replay",
                    details={"logical_id": work_ref.logical_id},
                )
            if reject_completed and work_ref.logical_id in self._completed_work_ids:
                return pc.ActionDecision(
                    allowed=False,
                    reason_code="work_already_completed",
                    details={"logical_id": work_ref.logical_id},
                )
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if not head_ok:
                    self.execution_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code=head_reason,
                    )
                    self._sync_controller_fence()
                    return pc.ActionDecision(allowed=False, reason_code=head_reason)
                facts = self._default_guard_facts(guard_facts)
                decision = pc.evaluate_action(self._gate_state(), work_ref, facts)
                if not decision.allowed:
                    return decision
                if not persist_intent:
                    return pc.ActionDecision(allowed=True)

                running_ref = replace(work_ref, state=pc.WorkState.RUNNING, reason_code="send_intent_recorded")
                try:
                    self._fire_fault("before_send_persist")
                    next_state = self._upsert_work_ref(self.execution_state, running_ref)
                    self._persist_locked(next_state, update_pointer=True)
                except Exception as exc:
                    self._persistence_failed = True
                    closed_state = replace(
                        self.execution_state,
                        admission_closed=True,
                        reason_code="persistence_failed",
                    )
                    self.execution_state = closed_state
                    self._sync_controller_fence()
                    return pc.ActionDecision(
                        allowed=False,
                        reason_code="persistence_failed",
                        details={"error": type(exc).__name__},
                    )

            self._in_flight_actions[work_ref.logical_id] = running_ref
            return pc.ActionDecision(allowed=True)

    def admit_cdp_fetch_request(
        self,
        request_id: str,
        request_url: str,
        *,
        method: str = "GET",
    ) -> tuple[pc.ActionDecision, str]:
        """Atomically recheck fence/owner and register a bounded in-flight CDP Fetch continuation.

        Must be called immediately before Fetch.continueRequest (with no intervening await)
        and paired with release_cdp_fetch_request in a finally block.
        """
        with self._dispatch_lock:
            if self._persistence_failed or self.fence_active():
                return pc.ActionDecision(allowed=False, reason_code="phase_fence_active"), ""
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if not head_ok:
                    self.execution_state = replace(self.execution_state, admission_closed=True, reason_code=head_reason)
                    self._sync_controller_fence()
                    return pc.ActionDecision(allowed=False, reason_code=head_reason), ""
                sec = (
                    pc.SideEffectClass.OBSERVATION_ONLY
                    if str(method or "GET").upper() in ("GET", "HEAD", "OPTIONS")
                    else pc.SideEffectClass.NON_DESTRUCTIVE
                )
                lid_seed = f"cdp:{request_id}:{request_url}:{uuid.uuid4().hex[:8]}"
                logical_id = f"cdp-{hashlib.sha256(lid_seed.encode('utf-8')).hexdigest()[:16]}"
                work_ref = self.make_work_ref(logical_id, actor=pc.Actor.AGENT, strategy_id="agent-cdp-fetch")
                facts = pc.GuardFacts(
                    current_owner_epoch=self.owner_epoch,
                    now_utc=time.time(),
                    now_monotonic=time.monotonic(),
                    in_flight_actions=len(self._in_flight_actions),
                    action_in_scope=True,
                    side_effect_class=sec,
                    requires_llm_generated_payload=False,
                    local_save_succeeded=not self._persistence_failed,
                )
                decision = pc.evaluate_action(self.execution_state, work_ref, facts)
                if not decision.allowed:
                    return decision, ""
                running_ref = replace(work_ref, state=pc.WorkState.RUNNING, reason_code="cdp_fetch_in_flight")
                self._in_flight_actions[logical_id] = running_ref
                return pc.ActionDecision(allowed=True), logical_id

    def release_cdp_fetch_request(self, logical_id: str, *, completed: bool = True) -> None:
        """Release a bounded in-flight CDP Fetch continuation registered by admit_cdp_fetch_request."""
        if not logical_id:
            return
        with self._dispatch_lock:
            self._in_flight_actions.pop(logical_id, None)

    def settle_action(
        self,
        logical_id: str,
        *,
        outcome: pc.WorkState,
        reason_code: str = "",
        attempt_ref: str = "",
        persist: bool = True,
    ) -> bool:
        """Settle a dispatch-started action after transport returns or crashes.

        If persistence fails after transport send, retains `UNKNOWN` and closes
        admission fail-closed so no unpersisted send can be silently replayed.
        """
        if self.recording_only:
            return True
        with self._dispatch_lock:
            prev = self._in_flight_actions.pop(logical_id, None)
            if prev is None:
                prev = next((w for w in self.execution_state.work_refs if w.logical_id == logical_id), None)
            if prev is None:
                return False
            attempts = prev.attempt_refs + ((attempt_ref,) if attempt_ref else ())
            settled = replace(
                prev,
                attempt_refs=attempts,
                state=outcome,
                reason_code=reason_code or outcome.value,
            )
            next_state = self._upsert_work_ref(self.execution_state, settled)
            if (next_state.status == pc.Status.STOPPING and not self._in_flight_actions
                    and next_state.control_intent is not None
                    and next_state.control_intent.kind == pc.ControlCommandKind.PAUSE):
                next_state = replace(next_state, status=pc.Status.PAUSED)
            if not persist:
                if outcome == pc.WorkState.COMPLETE:
                    self._completed_work_ids.add(logical_id)
                elif outcome == pc.WorkState.UNKNOWN:
                    self._unknown_work_ids.add(logical_id)
                self.execution_state = next_state
                return True

            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if not head_ok:
                    self._unknown_work_ids.add(logical_id)
                    self._completed_work_ids.discard(logical_id)
                    self._persistence_failed = True
                    unknown_ref = replace(
                        settled,
                        state=pc.WorkState.UNKNOWN,
                        reason_code=head_reason or "lineage_head_unreconciled",
                    )
                    self.execution_state = replace(
                        self._upsert_work_ref(self.execution_state, unknown_ref),
                        admission_closed=True,
                        reason_code=head_reason or "lineage_head_unreconciled",
                    )
                    self._sync_controller_fence()
                    return False
                try:
                    self._fire_fault("after_send_persist")
                    self._persist_locked(next_state, update_pointer=True)
                    if outcome == pc.WorkState.COMPLETE:
                        self._completed_work_ids.add(logical_id)
                    elif outcome == pc.WorkState.UNKNOWN:
                        self._unknown_work_ids.add(logical_id)
                    return True
                except Exception:
                    # Post-send persistence failure: mark UNKNOWN and close admission fail-closed.
                    self._unknown_work_ids.add(logical_id)
                    self._completed_work_ids.discard(logical_id)
                    self._persistence_failed = True
                    unknown_ref = replace(settled, state=pc.WorkState.UNKNOWN, reason_code="after_send_persist_failed")
                    self.execution_state = replace(
                        self._upsert_work_ref(self.execution_state, unknown_ref),
                        admission_closed=True,
                        reason_code="persistence_failed",
                    )
                    self._sync_controller_fence()
                    return False

    def make_work_ref(
        self,
        logical_id: str,
        *,
        actor: pc.Actor = pc.Actor.SCANNER,
        strategy_id: str = "default",
        dependency_refs: Sequence[str] = (),
    ) -> pc.WorkRef:
        adapter = "agent" if actor == pc.Actor.AGENT else (
            self.mode.value if self.mode in (pc.Mode.NORMAL, pc.Mode.AGENT) else "normal"
        )
        return pc.WorkRef(
            logical_id=logical_id,
            adapter=adapter,
            phase_visit_id=self.execution_state.phase_visit_id,
            actor=actor,
            strategy_id=strategy_id,
            dependency_refs=tuple(dependency_refs),
            attempt_refs=(),
            state=pc.WorkState.PLANNED,
            reason_code=None,
        )

    def evaluate_transport_fence(
        self,
        *,
        logical_id: str,
        actor: pc.Actor = pc.Actor.SCANNER,
        strategy_id: str = "transport",
        side_effect_class: pc.SideEffectClass = pc.SideEffectClass.NON_DESTRUCTIVE,
        requires_llm_generated_payload: bool = False,
        action_in_scope: bool = True,
        persist_intent: bool = True,
    ) -> pc.ActionDecision:
        """Convenience admission gate for Normal/Agent/Hybrid transport call sites."""
        if self.recording_only:
            return pc.ActionDecision(allowed=True)
        work_ref = self.make_work_ref(logical_id, actor=actor, strategy_id=strategy_id)
        facts = pc.GuardFacts(
            current_owner_epoch=self.owner_epoch,
            now_utc=time.time(),
            now_monotonic=time.monotonic(),
            in_flight_actions=self.in_flight_count,
            action_in_scope=action_in_scope,
            side_effect_class=side_effect_class,
            requires_llm_generated_payload=requires_llm_generated_payload,
            local_save_succeeded=not self._persistence_failed,
        )
        return self.admit_action(work_ref, guard_facts=facts, persist_intent=persist_intent)

    def evaluate_agent_action(
        self,
        action_name: str,
        action_params: Any = None,
        *,
        current_url: str = "",
        side_effect_class: pc.SideEffectClass | None = None,
        requires_llm_generated_payload: bool = False,
        persist_intent: bool = False,
    ) -> pc.ActionDecision:
        """Evaluate an Agent action against the canonical phase fence without mutating telemetry."""
        if side_effect_class is None:
            mutating_names = {
                "click_element",
                "click_element_by_index",
                "input_text",
                "input_test_value",
                "send_keys",
                "upload_file",
                "select_dropdown_option",
                "test_sqli",
                "test_xss",
                "test_ssti",
                "test_os",
                "test_path_traversal",
                "test_ssrf",
            }
            side_effect_class = (
                pc.SideEffectClass.NON_DESTRUCTIVE
                if action_name in mutating_names
                else pc.SideEffectClass.OBSERVATION_ONLY
            )
        target_hint = ""
        if isinstance(action_params, Mapping):
            target_hint = str(action_params.get("url") or action_params.get("field") or "")
        elif isinstance(action_params, str):
            target_hint = action_params
        lid_seed = f"agent:{action_name}:{current_url}:{target_hint}:{uuid.uuid4().hex[:8]}"
        logical_id = f"act-{hashlib.sha256(lid_seed.encode('utf-8')).hexdigest()[:16]}"
        return self.evaluate_transport_fence(
            logical_id=logical_id,
            actor=pc.Actor.AGENT,
            strategy_id=f"agent:{action_name}",
            side_effect_class=side_effect_class,
            requires_llm_generated_payload=requires_llm_generated_payload,
            persist_intent=persist_intent,
        )

    # ------------------------------------------------------------------
    # 権限付きの送信: 予約と送信意図の保存 → 送る直前の再確認 → 送信開始の確定
    # ------------------------------------------------------------------

    def _notify_slot_waiters(self) -> None:
        for loop, event in list(self._slot_waiters):
            try:
                loop.call_soon_threadsafe(event.set)
            except Exception:
                self._slot_waiters.discard((loop, event))

    def _notify_state_waiters(self) -> None:
        for loop, event in list(self._state_waiters):
            try:
                loop.call_soon_threadsafe(event.set)
            except Exception:
                self._state_waiters.discard((loop, event))

    def _attach_transition_artifact(
        self,
        state: pc.ExecutionState,
        *,
        from_phase: pc.Phase,
        from_visit_id: str,
        to_phase: pc.Phase,
        interrupted: bool = False,
    ) -> pc.ExecutionState:
        """フェーズ遷移完了時の成果物参照を同一保存 commit へ組み込む（advance_phase / CONFIRM_BOUNDARY 共通）。"""
        art_kind = None if interrupted else _PHASE_TRANSITION_ARTIFACT.get((from_phase, to_phase))
        if art_kind is None:
            return state
        base_art = next((a for a in state.artifact_refs if a.kind == pc.ArtifactKind.SCAN_CONTEXT), None)
        new_art = pc.ArtifactRef(
            artifact_id=f"art-{art_kind.value}-{uuid.uuid4().hex[:8]}",
            kind=art_kind,
            producer=self.identity,
            phase_visit_id=from_visit_id,
            plan_revision=state.plan_revision,
            policy_revision=base_art.policy_revision if base_art else "policy-v1",
            auth_context_id=base_art.auth_context_id if base_art else "auth-default",
            evidence_cursor=f"{self.identity.scan_id}:r{state.revision}",
            validity=pc.ArtifactValidity.READY,
        )
        kept = tuple(a for a in state.artifact_refs if a.kind != art_kind)
        return replace(state, artifact_refs=(*kept, new_art))

    @_under_dispatch_lock
    def open_boundary_confirmation(
        self,
        target_phase: pc.Phase,
        *,
        grant_remaining_seconds: float | None = None,
        session_remaining_seconds: float | None = None,
    ) -> pc.ConfirmationRecord | pc.Rejection:
        """フェーズ出口の確認待ちを ConfirmationRecord として永続化する（fail-closed）。"""
        if self.recording_only:
            return pc.Rejection("recording_only_commands_unsupported", "recording does not support confirmations")
        st = self.execution_state
        if (st.pending_confirmation is not None
                and st.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
                and st.pending_confirmation.to_phase == target_phase):
            return st.pending_confirmation
        if (st.pending_confirmation is not None
                and st.pending_confirmation.decision != pc.ConfirmationDecision.APPROVED):
            return pc.Rejection("invalid_transition", "existing confirmation cannot be overwritten")
        if st.spec.boundary_for(st.phase) != pc.BoundaryAction.CONFIRM and (
            st.boundary_plan_update is None
            or st.boundary_plan_update.phase_visit_id != st.phase_visit_id
            or st.boundary_plan_update.boundary_action != pc.BoundaryAction.CONFIRM
        ):
            upd = self._drive(pc.BoundaryPlanUpdate(
                command_id=f"confirm-plan-{uuid.uuid4().hex[:12]}", identity=self.identity,
                expected_revision=st.revision, phase_visit_id=st.phase_visit_id,
                kind=pc.BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
                boundary_action=pc.BoundaryAction.CONFIRM, expected_plan_revision=st.plan_revision))
            if isinstance(upd, pc.Rejection):
                return upd
            st = self.execution_state
        facts = replace(self._default_guard_facts(),
                        grant_remaining_seconds=grant_remaining_seconds,
                        session_remaining_seconds=session_remaining_seconds)
        res = self._drive(pc.BoundaryReachedCommand(
            command_id=f"confirm-open-{uuid.uuid4().hex[:12]}", identity=self.identity,
            expected_revision=st.revision, phase_visit_id=st.phase_visit_id,
            target_phase=target_phase, visit_outcome=pc.PhaseVisitOutcome.COMPLETED,
            reason_code="driver_phase_exited", confirmation_id=f"confirm-{uuid.uuid4().hex[:16]}",
            waiting_transition_id=f"tr-{uuid.uuid4().hex[:12]}"), guard_facts=facts)
        return res if isinstance(res, pc.Rejection) else self.execution_state.pending_confirmation  # type: ignore[return-value]

    @_under_dispatch_lock
    def open_plan_confirmation(
        self,
        *,
        grant_remaining_seconds: float | None = None,
        session_remaining_seconds: float | None = None,
    ) -> pc.ConfirmationRecord | pc.Rejection:
        """Explore 送信前の計画確認待ちを型付き command・reducer・_apply_command 経由で永続化する。"""
        if self.recording_only:
            return pc.Rejection("recording_only_commands_unsupported", "recording does not support confirmations")
        st = self.execution_state
        if (st.pending_confirmation is not None
                and st.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
                and st.pending_confirmation.from_phase == st.phase
                and st.pending_confirmation.to_phase == st.phase):
            return st.pending_confirmation
        facts = replace(self._default_guard_facts(),
                        grant_remaining_seconds=grant_remaining_seconds,
                        session_remaining_seconds=session_remaining_seconds)
        res = self._drive(pc.OpenPlanConfirmationCommand(
            command_id=f"plan-confirm-open-{uuid.uuid4().hex[:12]}",
            identity=self.identity,
            expected_revision=st.revision,
            phase_visit_id=st.phase_visit_id,
            confirmation_id=f"confirm-{uuid.uuid4().hex[:16]}",
            waiting_transition_id=f"tr-{uuid.uuid4().hex[:12]}",
        ), guard_facts=facts)
        return res if isinstance(res, pc.Rejection) else self.execution_state.pending_confirmation  # type: ignore[return-value]

    @_under_dispatch_lock
    def expire_pending_confirmation(
        self,
        *,
        reason_code: str = "approval_expired",
        disconnected: bool = False,
        restarted: bool = False,
        force_timeout: bool = False,
    ) -> pc.CommandReceipt | pc.Rejection:
        """未回答の保留中確認を期限切れ/切断として不承認で永続確定する。"""
        if self.recording_only:
            return pc.Rejection("recording_only_commands_unsupported", "recording does not support confirmations")
        st = self.execution_state
        pending = st.pending_confirmation
        if pending is None or pending.decision != pc.ConfirmationDecision.PENDING:
            return pc.Rejection("invalid_transition", "no pending confirmation to expire")
        now_utc = max(time.time(), pending.expires_at_utc) if force_timeout else time.time()
        now_mono = (max(time.monotonic(), pending.monotonic_deadline)
                    if (force_timeout and pending.monotonic_deadline is not None) else time.monotonic())
        facts = replace(self._default_guard_facts(), now_utc=now_utc, now_monotonic=now_mono,
                        disconnected=disconnected, restarted=restarted)
        res, _ = self._apply_command(pc.ExpireConfirmationCommand(
            command_id=f"expire-{uuid.uuid4().hex[:12]}", identity=self.identity,
            expected_revision=st.revision, confirmation_id=pending.confirmation_id,
            transition_id=f"tr-{uuid.uuid4().hex[:12]}", reason_code=reason_code), guard_facts=facts)
        return res

    async def wait_for_confirmation(
        self,
        confirmation_id: str,
        *,
        timeout: float | None = None,
        disconnect_event: Any = None,
    ) -> tuple[pc.ConfirmationDecision, str]:
        """保留中確認の永続決定を待つ。timeout/切断/未解決は必ず不承認で閉じる。"""
        import asyncio

        cap = float(pc.DEFAULT_CONFIRMATION_TIMEOUT_SECONDS)
        if timeout is not None:
            cap = min(cap, max(0.0, float(timeout)))
        wait_deadline = time.monotonic() + cap
        loop = asyncio.get_running_loop()
        def settled():
            st = self.execution_state
            pending = st.pending_confirmation
            if pending is None:
                if (st.phase == pc.Phase.FINALIZE and st.status == pc.Status.STOPPING
                        and st.phase_transitions
                        and st.phase_transitions[-1].boundary_decision_ref == confirmation_id
                        and st.phase_transitions[-1].outcome == pc.TransitionOutcome.ENTERED):
                    return pc.ConfirmationDecision.APPROVED, "boundary_approved"
                if st.status == pc.Status.RUNNING and not st.admission_closed:
                    return pc.ConfirmationDecision.APPROVED, "boundary_approved"
                return pc.ConfirmationDecision.SUPERSEDED, st.reason_code or "approval_expired"
            if pending.confirmation_id != confirmation_id:
                return pc.ConfirmationDecision.SUPERSEDED, st.reason_code or "approval_expired"
            if pending.decision != pc.ConfirmationDecision.PENDING:
                return pending.decision, st.reason_code or pending.decision.value
            if self._abort_requested:
                return pc.ConfirmationDecision.SUPERSEDED, "operator_abort"
            return None

        def expire(**how):
            # 失効を断られたら、その間に決まった結果を読み直す。
            result = self.expire_pending_confirmation(reason_code="approval_expired", **how)
            decided = settled() if isinstance(result, pc.Rejection) else None
            return decided or (pc.ConfirmationDecision.EXPIRED, "approval_expired")

        while True:
            if decided := settled():
                return decided
            pending = self.execution_state.pending_confirmation
            if disconnect_event is not None and disconnect_event.is_set():
                return expire(disconnected=True)
            now_mono, now_utc = time.monotonic(), time.time()
            rem = min([wait_deadline - now_mono, pending.expires_at_utc - now_utc,
                       *([] if pending.monotonic_deadline is None else [pending.monotonic_deadline - now_mono])])
            if rem <= 0.0:
                return expire(force_timeout=True)
            state_ev = asyncio.Event()
            entry = (loop, state_ev)
            with self._dispatch_lock:
                self._state_waiters.add(entry)
                cur = self.execution_state
                if (cur.pending_confirmation is None
                        or cur.pending_confirmation.confirmation_id != confirmation_id
                        or cur.pending_confirmation.decision != pc.ConfirmationDecision.PENDING):
                    state_ev.set()
            try:
                tasks = [asyncio.create_task(state_ev.wait())]
                if disconnect_event is not None:
                    tasks.append(asyncio.create_task(disconnect_event.wait()))
                done, pending_tasks = await asyncio.wait(tasks, timeout=rem, return_when=asyncio.FIRST_COMPLETED)
                for pt in pending_tasks:
                    pt.cancel()
                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                if not done:
                    return expire(force_timeout=True)
            finally:
                with self._dispatch_lock:
                    self._state_waiters.discard(entry)

    def _guard_facts(self, facts: Mapping[str, Any], **extra: Any) -> pc.GuardFacts:
        return pc.GuardFacts(
            current_owner_epoch=self.owner_epoch, now_utc=time.time(), now_monotonic=time.monotonic(),
            in_flight_actions=self.in_flight_count, local_save_succeeded=not self._persistence_failed,
            **facts, **extra)

    def _budget_block(self, *, own_requests: int = 0, own_concurrency: int = 0) -> str | None:
        """新しい送信を許せない予算の理由。使用量・予約量が不明な有限上限は通さない。"""
        budget = self.execution_state.budget_ref
        for dimension in ("target_requests", "active_seconds", "concurrency"):
            limit = budget.limits.get(dimension)
            if limit is None:
                continue
            used = budget.used.get(dimension)
            if used is None:
                return "budget_unknown"
            has_reserved = dimension in ("target_requests", "concurrency") or dimension in budget.reserved
            reserved_raw = budget.reserved.get(dimension) if has_reserved else 0
            if has_reserved and reserved_raw is None:
                return "budget_unknown"
            if dimension == "active_seconds" and self._clock_mark is not None:
                used += time.monotonic() - self._clock_mark
            own = own_requests if dimension == "target_requests" else (own_concurrency if dimension == "concurrency" else 0)
            if used + (reserved_raw or 0) - own >= limit:
                return "concurrency_limit_reached" if dimension == "concurrency" else "budget_exhausted"
        return None

    @staticmethod
    def _with_exhausted(budget: pc.BudgetSnapshot, used: dict, reserved: dict) -> pc.BudgetSnapshot:
        exhausted = tuple(
            key for key, limit in budget.limits.items()
            if limit is not None and used.get(key) is not None
            and (key not in reserved or reserved[key] is not None)
            and used[key] + (reserved.get(key) or 0) >= limit)
        return replace(budget, used=used, reserved=reserved, exhausted_dimensions=exhausted)

    def _count(self, used: Mapping[str, int] | None = None, reserved: Mapping[str, int] | None = None) -> None:
        """共有予算の増減。保存は呼び出し側の admission / settlement の保存に乗せる。"""
        budget = self.execution_state.budget_ref
        new_used, new_reserved = dict(budget.used), dict(budget.reserved)
        for target, deltas in ((new_used, used or {}), (new_reserved, reserved or {})):
            for key, delta in deltas.items():
                value = target.get(key, 0)
                target[key] = None if value is None else value + delta
        self.execution_state = replace(
            self.execution_state, budget_ref=self._with_exhausted(budget, new_used, new_reserved))

    def _project_budget(self, budget: pc.BudgetSnapshot, status: pc.Status) -> tuple[pc.BudgetSnapshot, float | None]:
        """保存の直前に、稼働時間を足して LLM の台帳の数を写す（二重に足さない）。"""
        used, reserved = dict(budget.used), dict(budget.reserved)
        now = time.monotonic()
        if self._clock_mark is not None and used.get("active_seconds") is not None:
            used["active_seconds"] = used.get("active_seconds", 0) + (now - self._clock_mark)
        next_clock_mark = now if status in (pc.Status.RUNNING, pc.Status.STOPPING) else None
        usage = self.checkpoint_state.llm_usage
        for target, row in ((used, usage), (reserved, (usage or {}).get("pending"))):
            # 台帳や数値が無い（観測していない）分は 0 ではなく不明。
            if isinstance(row, Mapping):
                inp, out, cost = row.get("input_tokens"), row.get("output_tokens"), row.get("cost_usd")
                target["llm_tokens"] = None if (inp is None or out is None) else inp + out
                target["llm_cost_usd"] = None if cost is None else cost
            else:
                target["llm_tokens"] = None
                target["llm_cost_usd"] = None
        projected = self._with_exhausted(budget, used, reserved)
        if self._llm_exhausted_dimensions:
            merged = tuple(sorted(set(projected.exhausted_dimensions) | self._llm_exhausted_dimensions))
            projected = replace(projected, exhausted_dimensions=merged)
        return projected, next_clock_mark

    def record_llm_budget_exhausted(self, reason: str, dimensions: Sequence[str] = ()) -> None:
        """LLM の scan_budget / budget_unknown 枯渇を phase_runtime の budget_ref と reason へ反映する。"""
        if self.recording_only:
            return
        reason_code = "budget_unknown" if reason == "budget_unknown" else "budget_exhausted"
        valid_dims = [d for d in dimensions if d in ("llm_tokens", "llm_cost_usd")]
        gap_tag = normalize_gap_ref(f"llm_budget:{reason}")
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            if self._persistence_failed:
                return
            head_ok, head_reason = self._check_durable_head_owner_current()
            if not head_ok:
                self._persistence_failed = True
                self._close_admission(head_reason)
                return
            self._llm_exhausted_dimensions.update(valid_dims)
            st = self.execution_state
            gaps = tuple(sorted(set(st.coverage.gap_refs) | ({gap_tag} if gap_tag else set())))
            cov = _compute_initial_coverage(
                spec=st.spec, plan_revision=st.plan_revision, revision=st.revision,
                work_refs=st.work_refs, frontier=st.coverage.frontier,
                known_required_unknown=st.coverage.known_required_count is None, gap_refs=gaps,
            )
            self.execution_state = replace(
                st,
                reason_code=st.reason_code or reason_code,
                coverage=cov,
            )
            self._commit_counts()

    def _close_admission(self, reason_code: str) -> None:
        self._closed_early = True
        self.execution_state = replace(self.execution_state, admission_closed=True, reason_code=reason_code)
        self._sync_controller_fence()

    def _commit_counts(self) -> bool:
        """現在の状態（予算を含む）を確定する。失敗したら以後は送らない。"""
        try:
            self._persist_locked(self.execution_state, update_pointer=True)
            return True
        except Exception:
            self._persistence_failed = True
            self._close_admission("persistence_failed")
            return False

    def _require_head(self) -> None:
        head_ok, head_reason = self._check_durable_head_owner_current()
        if not head_ok:
            self._persistence_failed = True
            self._close_admission(head_reason)
            raise PhaseFenceBlocked(head_reason)

    def _registered_ticket(self, ticket: Any) -> SendTicket:
        """この owner が今の epoch で発行して登録中の券そのものか確かめる。"""
        if (not isinstance(ticket, SendTicket)
                or self._open_tickets.get(ticket.ticket_id) is not ticket
                or ticket.owner_epoch != self.owner_epoch):
            raise PhaseFenceBlocked("invalid_send_ticket")
        return ticket

    def _require_send(
        self,
        url: str,
        method: str,
        resource_type: str,
        *,
        own_requests: int = 0,
        own_concurrency: int = 0,
    ) -> pc.WorkRef:
        if self.recording_only:
            raise PhaseFenceBlocked("recording_only_commands_unsupported")
        if self._persistence_failed:
            raise PhaseFenceBlocked("persistence_failed")
        self._require_head()
        if self.pause_pending():
            # 画像などは判定に使わないので、やり直しの理由にしない。
            if resource_type not in ("image", "stylesheet", "font", "media", "ping"):
                from .phase_gate import note_pause
                note_pause(self)
            raise PhaseFenceBlocked("operator_pause")
        try:
            raw = self.fact_provider(url, method, resource_type)
            facts = {key: bool(raw[key]) for key in SEND_FACTS}
        except Exception as exc:
            if not self.fence_active():
                self._close_admission("facts_unavailable")
                self._commit_counts()
            raise PhaseFenceBlocked("facts_unavailable") from exc
        block = self._budget_block(own_requests=own_requests, own_concurrency=own_concurrency)
        work = self.make_work_ref(f"wire-{uuid.uuid4().hex[:16]}", strategy_id="wire")
        decision = pc.evaluate_action(self._gate_state(), work, self._guard_facts(
            facts, budget_available=block is None,
            side_effect_class=(pc.SideEffectClass.OBSERVATION_ONLY if method.upper() in ("GET", "HEAD", "OPTIONS")
                               else pc.SideEffectClass.NON_DESTRUCTIVE)))
        if decision.allowed:
            return work
        if decision.reason_code == "budget_exhausted" and block is not None:
            reason = block
        elif decision.reason_code == "scope_changed" and facts["scope_valid"] and not facts["action_in_scope"]:
            reason = "action_out_of_scope"
        else:
            reason = decision.reason_code
        if reason not in _PER_REQUEST_DENIALS and not self.fence_active():
            self._close_admission(reason)
            self._commit_counts()
        raise PhaseFenceBlocked(reason)

    def reserve_send(self, url: str, method: str = "GET", resource_type: str = "") -> SendTicket:
        """枠を予約し、送信意図を保存する。保存できなければ送らせない。"""
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            self._require_send(url, method, resource_type)
            self._count(reserved={"target_requests": 1, "concurrency": 1})
            if not self._commit_counts():
                raise PhaseFenceBlocked("persistence_failed")
            ticket = SendTicket(
                f"send-{uuid.uuid4().hex[:16]}", url, method, resource_type,
                owner_epoch=self.owner_epoch,
            )
            self._open_tickets[ticket.ticket_id] = ticket
            return ticket

    async def reserve_send_async(self, url: str, method: str = "GET", resource_type: str = "") -> SendTicket:
        """並行上限に達していれば lock を持たずに空きを待ち、停止・時間・予算も見る。"""
        import asyncio

        while True:
            try:
                return self.reserve_send(url, method, resource_type)
            except PhaseFenceBlocked as exc:
                if exc.reason_code != "concurrency_limit_reached":
                    raise
            loop = asyncio.get_running_loop()
            event = asyncio.Event()
            entry = (loop, event)
            with self._dispatch_lock:
                self._slot_waiters.add(entry)
                if self.fence_active() or self._budget_block() != "concurrency_limit_reached":
                    event.set()
            try:
                timeout = 0.1
                limit = self.execution_state.budget_ref.limits.get("active_seconds")
                used = self.execution_state.budget_ref.used.get("active_seconds")
                if limit is not None and used is not None and self._clock_mark is not None:
                    remaining = max(0.0, limit - (used + (time.monotonic() - self._clock_mark)))
                    timeout = min(timeout, remaining)
                try:
                    await asyncio.wait_for(event.wait(), timeout=timeout)
                except asyncio.TimeoutError:
                    pass
            finally:
                with self._dispatch_lock:
                    self._slot_waiters.discard(entry)

    def dispatch_send(self, ticket: SendTicket) -> None:
        """最初の 1 byte を出す直前に 1 回だけ呼ぶ。待っている間の停止・失効はここで止める。"""
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            reg = self._registered_ticket(ticket)
            if reg.ticket_id in self._ticket_dispatched:
                raise PhaseFenceBlocked("ticket_already_dispatched")
            # この券の分は予約に入っているので、自分自身では上限に掛けない。
            work = self._require_send(
                reg.url, reg.method, reg.resource_type, own_requests=1, own_concurrency=1,
            )
            # 保存済みの予約が残るので、この後落ちても「使ったかもしれない」分は戻らない。
            self._count(used={"target_requests": 1, "concurrency": 1},
                        reserved={"target_requests": -1, "concurrency": -1})
            self._ticket_dispatched.add(reg.ticket_id)
            reg.dispatched = True
            if reg.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                self.unsafe_dispatches += 1
            self._in_flight_actions[reg.ticket_id] = work

    def recheck_send(self, ticket: SendTicket) -> None:
        """同じ要求の後続段階（CONNECT → TLS → header）で、止まっていないか再確認する。"""
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            reg = self._registered_ticket(ticket)
            if reg.ticket_id not in self._ticket_dispatched:
                raise PhaseFenceBlocked("ticket_not_dispatched")
            self._require_send(
                reg.url, reg.method, reg.resource_type, own_requests=1, own_concurrency=1,
            )

    def bind_policy_revision(self, policy_revision: str) -> None:
        """開始時の範囲規則の指紋を初期成果物へ記録する（継続元の指紋は上書きしない）。"""
        if self.recording_only or not policy_revision:
            return
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            self._require_head()  # 古い epoch の owner が head を巻き戻さない
            st = self.execution_state
            if not st.artifact_refs or any(a.policy_revision != "policy-v1" for a in st.artifact_refs):
                return
            updated = tuple(replace(a, policy_revision=policy_revision) for a in st.artifact_refs)
            self.execution_state = replace(st, artifact_refs=updated)
            self._commit_counts()

    def settle_send(self, ticket: SendTicket) -> None:
        """送信の終わり。登録中の正規券だけを受け、送っていない予約だけ枠を返す。"""
        with self._dispatch_lock:
            if (isinstance(ticket, SendTicket) and ticket.closed
                    and ticket.ticket_id not in self._open_tickets):
                if ticket.owner_epoch == self.owner_epoch:
                    return
                raise PhaseFenceBlocked("invalid_send_ticket")
            reg = self._registered_ticket(ticket)
            self._open_tickets.pop(reg.ticket_id, None)
            reg.closed = True
            was_dispatched = reg.ticket_id in self._ticket_dispatched
            self._ticket_dispatched.discard(reg.ticket_id)
            transition_to_paused = False
            if was_dispatched:
                self._in_flight_actions.pop(reg.ticket_id, None)
                self._count(used={"concurrency": -1})
                # PAUSE 中に既送信要求がすべて精算されたら stopping → paused へ移る。
                st = self.execution_state
                if (st.status == pc.Status.STOPPING
                        and not self._in_flight_actions
                        and st.control_intent is not None
                        and st.control_intent.kind == pc.ControlCommandKind.PAUSE):
                    transition_to_paused = True
            else:
                self._count(reserved={"target_requests": -1, "concurrency": -1})
            with _lineage_commit_lock(self.output_base, self.lineage_id):
                head_ok, head_reason = self._check_durable_head_owner_current()
                if head_ok:
                    if transition_to_paused:
                        self.execution_state = replace(self.execution_state, status=pc.Status.PAUSED)
                    self._commit_counts()
                else:
                    self._persistence_failed = True
                    self._close_admission(head_reason)
            self._notify_slot_waiters()

    def begin_step(self) -> None:
        """検査の作業単位を 1 つ始める。上限・不明に達していれば閉じて断る。"""
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            # 一時停止中に始めた単位は送信口が止める。停止中は新しい単位を始めない。
            if self.fence_active() and not self.pause_pending():
                raise PhaseFenceBlocked(self.execution_state.reason_code or "phase_fence_active")
            self._require_head()
            budget = self.execution_state.budget_ref
            limit, used = budget.limits.get("work_steps"), budget.used.get("work_steps")
            res = budget.reserved.get("work_steps") if "work_steps" in budget.reserved else 0
            if limit is not None and (used is None or res is None):
                self._close_admission("budget_unknown")
                self._commit_counts()
                raise PhaseFenceBlocked("budget_unknown")
            if limit is not None and used + (res or 0) >= limit:
                self._close_admission("budget_exhausted")
                self._commit_counts()
                raise PhaseFenceBlocked("budget_exhausted")
            self._count(used={"work_steps": 1})
            if not self._commit_counts():
                raise PhaseFenceBlocked("persistence_failed")
            self._unit_open = True

    @_under_dispatch_lock
    def advance_phase(self, phase: pc.Phase, *, interrupted: bool = False) -> None:
        """権限付きの検査で、driver が到達した区切りを reducer に渡す。

        止める境界と終点は Finalize へ落とす。進めない理由があれば admission を閉じる。
        """
        if self.recording_only or self.execution_state.phase in (phase, pc.Phase.FINALIZE):
            return
        self._unit_open = False
        if self.execution_state.phase == self.execution_state.spec.end_phase:
            phase = pc.Phase.FINALIZE
        command = self._boundary_command(phase, interrupted)
        receipt = self._drive(command)
        if isinstance(receipt, pc.Rejection) and receipt.reason_code == "planned_boundary_stop":
            receipt = self._drive(replace(command, command_id=f"drive-{uuid.uuid4().hex}",
                                          target_phase=pc.Phase.FINALIZE))
        if isinstance(receipt, pc.Rejection) and not self.pause_pending():
            with self._dispatch_lock:
                self._close_admission(receipt.reason_code)

    def _drive(self, command, *, guard_facts: pc.GuardFacts | None = None) -> pc.CommandReceipt | pc.Rejection:
        """driver の区切りを適用する。保存できなければ送信を閉じ、後始末は続ける。"""
        try:
            return self._apply_command(command, guard_facts=guard_facts)[0]
        except Exception:
            with self._dispatch_lock:
                self._persistence_failed = True
                self._close_admission("persistence_failed")
            return pc.Rejection(reason_code="persistence_failed", message="phase commit failed")

    def update_coverage(
        self, reconciled: Mapping[str, Any] | None, *, selected_checks: Sequence[str] = (),
        frontier: pc.FrontierState = pc.FrontierState.OPEN, extra_gaps: Sequence[str] = (),
        known_required_unknown: bool = False,
    ) -> pc.CoverageView:
        """永続 detector 判定・gap・frontier を CoverageView へ反映し永続化する。"""
        if self.recording_only:
            st = self.execution_state
            work_refs, eff_frontier, derived_unknown, gaps = reconcile_coverage_inputs(
                reconciled, selected_checks=selected_checks, existing_work_refs=st.work_refs,
                phase_visit_id=st.phase_visit_id, frontier=frontier, extra_gaps=extra_gaps,
            )
            return _compute_initial_coverage(
                spec=st.spec, plan_revision=st.plan_revision, revision=st.revision, work_refs=work_refs,
                frontier=eff_frontier, known_required_unknown=bool(known_required_unknown or derived_unknown), gap_refs=gaps,
            )
        with self._dispatch_lock, _lineage_commit_lock(self.output_base, self.lineage_id):
            st = self.execution_state
            if self._persistence_failed:
                return st.coverage
            head_ok, head_reason = self._check_durable_head_owner_current()
            if not head_ok:
                self._persistence_failed = True
                self._close_admission(head_reason)
                return st.coverage
            # 計画由来 gap（unknown_plan:* / evidence_missing / evidence_incomplete:*）は毎回再計算し、
            # 予算・記録失敗・フェーズエラー等の永続 gap のみ引き継ぐ。
            sticky_gaps = tuple(g for g in st.coverage.gap_refs if not _is_planned_gap(g))
            work_refs, eff_frontier, derived_unknown, gaps = reconcile_coverage_inputs(
                reconciled, selected_checks=selected_checks, existing_work_refs=st.work_refs,
                phase_visit_id=st.phase_visit_id, frontier=frontier, extra_gaps=(*sticky_gaps, *extra_gaps),
            )
            cov = _compute_initial_coverage(
                spec=st.spec, plan_revision=st.plan_revision, revision=st.revision, work_refs=work_refs,
                frontier=eff_frontier, known_required_unknown=bool(known_required_unknown or derived_unknown), gap_refs=gaps,
            )
            self._completed_work_ids.update(w.logical_id for w in work_refs if w.state == pc.WorkState.COMPLETE)
            self.execution_state = replace(st, work_refs=work_refs, coverage=cov)
            self._commit_counts()
            return cov

    def report_sends_closed(self) -> bool:
        """LLM など対象以外への送信も止めるか。最後まで進んだ検査のレポート分析は止めない。"""
        if not self.fence_active():
            return False
        state = self.execution_state
        completed = (state.status == pc.Status.STOPPING and state.control_intent is None
                     and not self._closed_early and not self._persistence_failed
                     and [visit.phase for visit in state.phase_visits[-2:]]
                     == [pc.Phase.VALIDATE, pc.Phase.FINALIZE])
        return not completed

    def _is_full_coverage_satisfied(self) -> bool:
        cov = self.execution_state.coverage
        return (cov.full_fulfillment == pc.CoverageFulfillment.SATISFIED
                and cov.frontier == pc.FrontierState.CLOSED
                and not cov.gap_refs and not self._closed_early)

    @_under_dispatch_lock
    def finish_execution(self, observed_status: str) -> None:
        """Finalize を閉じて終端にする。coverage の充足事実に基づいて終端状態を決める。"""
        if self.recording_only or self.execution_state.status in pc.TERMINAL_STATUSES:
            return
        self.advance_phase(pc.Phase.FINALIZE, interrupted=observed_status != "done")
        cov = self.execution_state.coverage
        facts = replace(self._default_guard_facts(), full_coverage_satisfied=self._is_full_coverage_satisfied(),
                        has_required_gaps=bool(cov.gap_refs) or cov.frontier != pc.FrontierState.CLOSED)
        receipt = self._drive(self._complete_command(observed_status), guard_facts=facts)
        if isinstance(receipt, pc.Rejection):
            with self._dispatch_lock:
                self._close_admission(receipt.reason_code)

    def read_only_projection(self) -> dict[str, Any]:
        """Return a sanitized read-only projection of committed execution state for monitors/APIs."""
        if self.recording_only:
            if self._closed and self.execution_state.status not in pc.TERMINAL_STATUSES and not self._recording_unavailable:
                return unavailable_phase_projection("phase_writer_interrupted")
            if self._recording_unavailable:
                return unavailable_phase_projection(self._recording_unavailable)
            return recording_phase_projection(execution_state_to_dict(self._committed_execution_state) |
                                              {"recording_only": True})
        st = self.execution_state
        return sanitize_execution_metadata({
            "identity": _identity_to_dict(st.identity),
            "revision": st.revision,
            "plan_revision": st.plan_revision,
            "phase": st.phase.value,
            "phase_visit_id": st.phase_visit_id,
            "status": st.status.value,
            "reason_code": st.reason_code,
            "admission_closed": st.admission_closed,
            "fence_active": self.fence_active(),
            "control_intent": _control_intent_to_dict(st.control_intent),
            "boundary_plan_update": _bpu_to_dict(st.boundary_plan_update),
            "pending_confirmation": (
                {
                    "confirmation_id": st.pending_confirmation.confirmation_id,
                    "from_phase": st.pending_confirmation.from_phase.value,
                    "to_phase": st.pending_confirmation.to_phase.value,
                    "expires_at_utc": st.pending_confirmation.expires_at_utc,
                    "decision": st.pending_confirmation.decision.value,
                }
                if st.pending_confirmation is not None
                else None
            ),
            "coverage": _coverage_to_dict(st.coverage),
            "phase_history_provenance": st.phase_history_provenance.value,
            "visit_count": len(st.phase_visits),
            "transition_count": len(st.phase_transitions),
        }, record=True)

    def disable_recording(self, reason_code: str) -> None:
        """欠落した履歴は復旧しない。以後の旧 checkpoint 保存へ未対応を渡す。"""
        if not self.recording_only:
            raise PhaseRuntimeError("only recording can degrade to unsupported")
        self._recording_unavailable = reason_code
        self.checkpoint_state.execution = unavailable_phase_projection(reason_code)
        self.close()

    def record_phase(self, phase: pc.Phase, *, interrupted: bool = False) -> None:
        """既存 driver が到達した区切りだけを、既存 reducer で commit する。"""
        if not self.recording_only or self._recording_unavailable:
            return
        if self.execution_state.phase == phase:
            return
        receipt, _ = self._apply_command(self._boundary_command(phase, interrupted))
        if isinstance(receipt, pc.Rejection):
            raise PhaseRuntimeError(receipt.reason_code)

    def _boundary_command(self, phase: pc.Phase, interrupted: bool):
        prefix = "record" if self.recording_only else "drive"
        fields = dict(command_id=f"{prefix}-{uuid.uuid4().hex}", identity=self.identity,
                      expected_revision=self.revision,
                      phase_visit_id=self.execution_state.phase_visit_id,
                      next_visit_id=f"visit-{uuid.uuid4().hex}",
                      exit_transition_id=f"tr-{uuid.uuid4().hex}",
                      enter_transition_id=f"tr-{uuid.uuid4().hex}")
        if phase == pc.Phase.FINALIZE and (self.recording_only or interrupted or self.fence_active()):
            return pc.CloseToFinalizeCommand(
                **fields, exit_outcome=(pc.PhaseVisitOutcome.PARTIAL if interrupted
                                        else pc.PhaseVisitOutcome.COMPLETED),
                reason_code="driver_interrupted" if interrupted else "driver_phase_exited")
        return pc.BoundaryReachedCommand(
            **fields, target_phase=phase,
            confirmation_id=None if self.recording_only else f"confirm-{uuid.uuid4().hex}",
            visit_outcome=pc.PhaseVisitOutcome.PARTIAL if interrupted else pc.PhaseVisitOutcome.COMPLETED,
            reason_code="driver_interrupted" if interrupted else "driver_phase_exited")

    def _complete_command(self, observed_status: str) -> pc.CompleteFinalizeCommand:
        prefix = "record" if self.recording_only else "drive"
        st = self.execution_state
        status = {"aborted": pc.Status.CANCELED, "failed": pc.Status.FAILED}.get(observed_status, pc.Status.PARTIAL)
        reason = {"aborted": "driver_aborted", "failed": "driver_failed", "incomplete": "driver_incomplete"}.get(
            observed_status, "execution_finished_coverage_unknown")
        if self._stopping_at_boundary():
            status, reason = pc.Status.PARTIAL, "stopped_at_safe_boundary"
        elif st.reason_code == "planned_boundary_stop":
            status, reason = pc.Status.PARTIAL, "planned_boundary_stop"
        elif not self.recording_only and observed_status == "done":
            if st.spec.depth in (pc.Depth.QUICK, pc.Depth.ADAPTIVE):
                status, reason = pc.Status.PARTIAL, "planned_depth_stop"
            elif self._is_full_coverage_satisfied():
                status, reason = pc.Status.COMPLETED, "full_coverage_satisfied"
        return pc.CompleteFinalizeCommand(
            command_id=f"{prefix}-{uuid.uuid4().hex}", identity=self.identity,
            expected_revision=self.revision, phase_visit_id=st.phase_visit_id,
            exit_transition_id=f"tr-{uuid.uuid4().hex}", terminal_status=status, reason_code=reason)

    def finish_recording(self, observed_status: str) -> None:
        if not self.recording_only or self._recording_unavailable:
            return
        if self.execution_state.status in pc.TERMINAL_STATUSES:
            return
        self.record_phase(pc.Phase.FINALIZE, interrupted=observed_status != "done")
        receipt, _ = self._apply_command(self._complete_command(observed_status))
        if isinstance(receipt, pc.Rejection):
            raise PhaseRuntimeError(receipt.reason_code)


def unavailable_phase_projection(reason_code: str, *, legacy: bool = False) -> dict[str, Any]:
    return {"availability": "legacy" if legacy else "unsupported", "recording_only": None if legacy else True,
            "status": "unknown", "reason_code": reason_code, "phase": None,
            "coverage": None, "work_counts": None}


def unknown_recording_coverage() -> dict[str, Any]:
    return {"known_required_count": None, "required_counts": None,
            "optional_count": None, "not_applicable_count": None,
            "frontier": "unknown", "fulfillment": "unknown",
            "full_fulfillment": "unknown", "known_plan_fraction": None}


def recording_phase_projection(raw: Mapping[str, Any]) -> dict[str, Any]:
    """資格情報やパスを含み得る自由文・参照を公開しない。"""
    if raw.get("availability") == "unsupported":
        return unavailable_phase_projection("phase_recording_unavailable")
    state = execution_state_from_dict(raw)
    status = state.status.value
    return {"availability": "supported", "recording_only": True,
            "revision": state.revision, "phase": state.phase.value, "status": status,
            "reason_code": state.reason_code if state.reason_code in {
                None, "driver_aborted", "driver_failed", "execution_finished_coverage_unknown",
                "driver_phase_exited", "driver_interrupted", "driver_incomplete"} else "phase_recorded",
            "observed_status": ({"canceled": "aborted", "failed": "failed"}.get(status,
                                "incomplete" if state.reason_code == "driver_incomplete" else
                                "done" if status == "partial" and state.reason_code ==
                                "execution_finished_coverage_unknown" else "running")),
            "phase_history_provenance": state.phase_history_provenance.value,
            "visits": [{"phase": visit.phase.value, "outcome": visit.outcome.value}
                       for visit in state.phase_visits],
            "visit_count": len(state.phase_visits), "transition_count": len(state.phase_transitions),
            "requested_depth": state.spec.depth.value,
            "coverage": unknown_recording_coverage(),
            "work_counts": None}


def stored_phase_projection(scan_dir: Path) -> dict[str, Any]:
    """保存済み内容を修復せず読み、書き手不在の実行は不明として返す。"""
    try:
        for path in (scan_dir, cp.checkpoint_path(scan_dir), scan_dir / "scan_config.json",
                     scan_dir / RECORDING_LOCK_NAME, scan_dir / "agent_state.json"):
            _ensure_not_symlink(path)
        path = cp.checkpoint_path(scan_dir)
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if not isinstance(data, dict):
            raise PhaseStorageError("invalid checkpoint")
        raw = data.get("execution")
        if "execution" in data and (not isinstance(raw, dict) or not raw):
            raise PhaseStorageError("invalid execution")
        if not raw:
            config_path = scan_dir / "scan_config.json"
            config = json.loads(config_path.read_text()) if config_path.is_file() else {}
            config = config.get("config", config) if isinstance(config, dict) else {}
            if (isinstance(config, dict) and (config.get("agent_mode") or config.get("hybrid_mode"))) or (scan_dir / "agent_state.json").is_file():
                return unavailable_phase_projection("mode_unsupported")
            return unavailable_phase_projection("legacy_phase_history_unknown", legacy=True)
        if raw.get("availability") == "unsupported":
            reason = raw.get("reason_code")
            allowed = {"checkpoint_disabled", "phase_storage_unavailable", "phase_commit_failed",
                       "phase_resume_unsupported", "mode_unsupported", "phase_lock_unsupported",
                       "phase_transition_unsupported"}
            return unavailable_phase_projection(reason if reason in allowed else "phase_recording_unavailable")
        if not raw.get("recording_only"):
            return unavailable_phase_projection("phase_projection_unsupported")
        state = execution_state_from_dict(raw)
        if state.identity.scan_id != scan_dir.name:
            raise PhaseStorageError("scan identity mismatch")
        view = recording_phase_projection(raw)
        if state.status not in pc.TERMINAL_STATUSES and not _RecordingWriterLease.active(scan_dir):
            return unavailable_phase_projection("phase_writer_interrupted")
        return view
    except (OSError, ValueError, TypeError, KeyError, RecursionError, PhaseRuntimeError):
        return unavailable_phase_projection("phase_history_unreadable")
