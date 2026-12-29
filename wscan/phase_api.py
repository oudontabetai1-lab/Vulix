"""実行操作の入力・安全な応答。HTTP と WS はこの契約を共有する。"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

from . import phase_contract as pc, phase_runtime as runtime
from .phase_settings import normalize_execution

MAX_COMMAND_BYTES = 16 * 1024
MAX_START_BYTES = 256 * 1024
_LOG = logging.getLogger(__name__)
_START_KEYS = {"command_id", "start_intent"}
_EXECUTION_KEYS = _START_KEYS | {"execution", "execution_limits"}
# engine が pause を待って再開できるようになるまで、公開の口では受け付けない。
_UNAVAILABLE_KINDS = frozenset({pc.ControlCommandKind.PAUSE, pc.ControlCommandKind.RESUME})
_STORAGE_REASONS = {"persistence_failed", "phase_storage_unavailable", "head_snapshot_corrupt",
                    "lineage_head_unreconciled", "head_revision_mismatch", "snapshot_write_failed"}
_CONFLICT_REASONS = {"command_id_conflict", "stale_revision", "identity_mismatch",
    "approval_expired", "approval_refused", "approval_required", "invalid_transition",
    "scope_changed", "policy_changed", "artifact_stale", "budget_exhausted", "budget_unknown",
    "auth_revalidation_required", "depth_bounds_required", "invalid_phase_history",
    "recording_only_commands_unsupported", "lineage_active_conflict", "command_capacity_exhausted"}


def error(reason: str, status: int, **safe_fields) -> tuple[dict, int]:
    return {"reason_code": reason, **safe_fields}, status


def rejection(value: pc.Rejection) -> tuple[dict, int]:
    # message/details はパス・例外文・別の実行の情報を含み得る。
    reason = value.reason_code
    if reason in _STORAGE_REASONS:
        return error("phase_storage_unavailable", 503)
    if reason == "unsupported_execution_contract":
        return error(reason, 422, reasons=["execution_controls_not_available"])
    if reason in _CONFLICT_REASONS:
        return error(reason, 409)
    if reason.startswith("invalid_"):
        return error("invalid_command", 400)
    return error("execution_command_rejected", 409)


def decode(raw: bytes | str, limit: int = MAX_COMMAND_BYTES):
    def pairs(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate key")
            obj[key] = value
        return obj

    def nonfinite(_):
        raise ValueError("nonfinite number")

    if len(raw if isinstance(raw, bytes) else raw.encode("utf-8")) > limit:
        raise ValueError("body too large")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    if not isinstance(value, dict):
        raise ValueError("object required")
    return value


async def read_command(request):
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > MAX_COMMAND_BYTES:
            raise ValueError("body too large")
    return decode(bytes(raw))


def start_enabled() -> bool:
    """権限付きの開始を受けるか。公開するまで閉じ、設定・環境変数・要求からは開けない。"""
    return False


def _checked_intent(raw, config):
    """``config.execution`` の変換結果で開始要求を検証する。``(intent, 設定)`` か拒否。"""
    settings = normalize_execution(config)
    if settings is None:
        return pc.Rejection("invalid_start_intent", "config.execution required")
    if isinstance(settings, pc.Rejection):
        return settings
    intent = pc.validate_start_intent(raw, capabilities=settings.capabilities)
    if isinstance(intent, pc.Rejection):
        return intent
    if intent.execution != settings.spec:
        return pc.Rejection("invalid_start_intent", "execution differs from config")
    return intent, settings


def typed_start(body):
    """従来の要求は None。明示要求は欠損・重複した設定を補完しない。"""
    if not isinstance(body, dict):
        return pc.Rejection("invalid_start_intent", "object required")
    config = body.get("config", body)
    if isinstance(config, dict) and "config" in body and _START_KEYS.intersection(config):
        return pc.Rejection("invalid_start_intent", "request ID is not configuration")
    if not _START_KEYS.intersection(body):
        return None
    if ("config" not in body or not _START_KEYS.issubset(body)
            or set(body) - {"config", "command_id", "start_intent", "action",
                            *(("approved_reads",) if start_enabled() else ())}
            or not isinstance(config, dict) or not isinstance(body["start_intent"], dict)):
        return pc.Rejection("invalid_start_intent", "typed start envelope required")
    raw = body["start_intent"]
    if (raw.get("command_id") != body["command_id"] or raw.get("config") != config
            or not isinstance(raw.get("execution"), dict)):
        return pc.Rejection("invalid_start_intent", "start identity or configuration mismatch")
    if not start_enabled():
        return pc.validate_start_intent(raw)
    checked = _checked_intent(raw, config)
    return checked if isinstance(checked, pc.Rejection) else checked[0]


def requests_execution(*bodies) -> bool:
    """権限付きの開始を求める項目があるか。置き場所が違っても従来の開始へ落とさない。"""
    return any(_EXECUTION_KEYS.intersection(body) for body in bodies if isinstance(body, dict))


def public_start_denial():
    # 能力公開までの共通ゲート。受付・ID採番・保存・driver より前に呼ぶ。
    return error("unsupported_execution_contract", 422,
                 reasons=["execution_start_not_available"])


def _controls_unavailable():
    return error("unsupported_execution_contract", 422,
                 reasons=["execution_controls_not_available"])


def _pause_unavailable():
    return error("unsupported_execution_contract", 422, reasons=["pause_not_available"])


def _identity_view(identity):
    return {"scan_id": identity.scan_id, "run_id": identity.run_id,
            "lineage_id": identity.lineage_id, "owner_epoch": identity.owner_epoch}


def receipt_view(receipt):
    return {"command_id": receipt.command_id,
            "identity": _identity_view(receipt.identity) if receipt.identity else None,
            "admitted_revision": receipt.admitted_revision,
            "applied_revision": receipt.applied_revision, "state": receipt.state.value,
            "reason_code": receipt.reason_code}


def receipts(state):
    return [receipt_view(r) for r in pc.operator_receipts(state)]


def stored_receipts(directory: Path):
    """読取りだけ。壊れた状態や記録専用から権限を作らない。"""
    try:
        state = stored_state(directory)
        return receipts(state) if state else []
    except (OSError, ValueError, TypeError, RecursionError, runtime.PhaseRuntimeError):
        return []


def stored_state(directory):
    """公開済み head と snapshot が一致する場合だけ読む。修復・owner 作成はしない。"""
    runtime._ensure_not_symlink(directory)
    runtime._ensure_not_symlink(runtime.cp.checkpoint_path(directory))
    _, state, raw, err = runtime._load_checkpoint_execution(directory)
    if err or state is None:
        return None
    if state.identity.scan_id != directory.name or raw.get("recording_only"):
        return None
    pointer = runtime._lineage_head_path(directory.parent, state.identity.lineage_id)
    runtime._ensure_not_symlink(pointer)
    head = json.loads(pointer.read_text())
    if (not isinstance(head, dict)
            or head.get("schema_version") != runtime.HEAD_POINTER_SCHEMA_VERSION
            or head.get("scan_id") != state.identity.scan_id
            or head.get("run_id") != state.identity.run_id
            or head.get("owner_epoch") != state.identity.owner_epoch
            or head.get("revision") != state.revision
            or head.get("digest") != runtime._compute_state_digest(raw)):
        raise runtime.PhaseStorageError("head is not published")
    return state


def execute_stored(directory, scan_id, body):
    """終了後の再送だけを照合する。新しい owner や送信権限は作らない。"""
    command = pc.validate_operator_command(body)
    if isinstance(command, pc.Rejection):
        return rejection(command)
    try:
        state = stored_state(directory)
    except (OSError, ValueError, TypeError, RecursionError, runtime.PhaseRuntimeError):
        return error("scan_not_found", 404)
    if state is None:
        return _controls_unavailable()
    if command.identity != state.identity or scan_id != state.identity.scan_id:
        return error("identity_mismatch", 409)
    if command.kind in _UNAVAILABLE_KINDS:
        return _pause_unavailable()
    saved = state.receipts.get(command.command_id)
    if saved is None:
        return error("execution_command_rejected", 409)
    if saved.request_fingerprint != pc.command_fingerprint(command):
        return error("command_id_conflict", 409)
    return {"receipt": receipt_view(saved), "phase_execution": {
        "identity": _identity_view(state.identity), "revision": state.revision,
        "plan_revision": state.plan_revision, "status": state.status.value,
        "phase": state.phase.value, "admission_closed": state.admission_closed}}, 200


def execute(owner, scan_id, body, principal):
    command = pc.validate_operator_command(body)
    if isinstance(command, pc.Rejection):
        return rejection(command)
    if owner is None:
        return _controls_unavailable()
    if owner.recording_only:
        return error("recording_only_commands_unsupported", 409)
    if scan_id != owner.identity.scan_id or command.identity != owner.identity:
        return error("identity_mismatch", 409)
    if command.kind in _UNAVAILABLE_KINDS:
        return _pause_unavailable()
    result, state = owner.apply_operator_command(command, principal=principal)
    if isinstance(result, pc.Rejection):
        # reducer の invalid_spec は要求の形ではなく、有限の上限が無いという現在の状態。
        payload, status = (error("depth_bounds_required", 409) if result.reason_code == "invalid_spec"
                           else rejection(result))
        if result.reason_code == "stale_revision":
            payload["current"] = {"identity": _identity_view(state.identity),
                                  "revision": state.revision, "plan_revision": state.plan_revision}
        return payload, status
    return {"receipt": receipt_view(result), "phase_execution": owner.read_only_projection()}, 200


def _start_keys(principal, command_id):
    # 要求 ID に安定した系譜を対応付ける。再起動後も新しい検査を採番しない。
    return hashlib.sha256((principal + "\0" + command_id).encode()).hexdigest()[:32]


def start_lineage(principal, command_id):
    return "lineage-" + _start_keys(principal, command_id)


def saved_start(output_base, lineage_id, intent):
    """受理済みの同じ開始要求の応答。未受理なら None。何も作らず、起動もしない。"""
    base = Path(output_base)
    if not runtime._lineage_head_path(base, lineage_id).exists():
        return None
    with runtime._lineage_commit_lock(base, lineage_id):
        head = runtime.reconcile_lineage_head(base, lineage_id)
    if not head.reconciled or head.head_state is None:
        return error("phase_storage_unavailable", 503)
    receipt = head.receipt_index.get(intent.command_id)
    if receipt is None:
        return None
    if receipt.request_fingerprint != pc.command_fingerprint(intent):
        return error("command_id_conflict", 409)
    return {"receipt": receipt_view(receipt), "receipts": receipts(head.head_state),
            "status": head.head_state.status.value, "driver_dispatched": None}, 200


def commit_start(intent, *, output_base, principal, validate, driver,
                 config=None, checks=None, reserve=None):
    """非公開の開始受付。上限と読み取り計画まで owner へ渡し、永続 receipt の後で一度だけ起動する。

    ``config`` は実 URL へ戻した設定（省略は要求の設定）。``reserve`` は新規のときだけ呼び、
    検査の出力先を返す。
    """
    if failed := validate():
        return None, rejection(failed)
    if config is None:
        config = intent.get("config") if isinstance(intent, dict) else intent.config
    checked = _checked_intent(intent, config)
    if isinstance(checked, pc.Rejection):
        return None, rejection(checked)
    validated, settings = checked
    if validated.kind != pc.StartIntentKind.START:
        return None, error("unsupported_execution_contract", 422, reasons=["continuation_not_available"])
    lineage_id = start_lineage(principal, validated.command_id)
    owner = None
    try:
        if saved := saved_start(output_base, lineage_id, validated):
            return None, saved
        directory = Path(reserve()) if reserve else Path(output_base) / ("scan-" + lineage_id[len("lineage-"):])
        owner, result = runtime.PhaseRunOwner.start_new(
            output_base=output_base, scan_dir=directory, lineage_id=lineage_id,
            target_url=str(config["url"]).strip(),
            checks=list(checks if checks is not None else config.get("checks") or []),
            intent=validated, capabilities=settings.capabilities, budget_limits=settings.limits)
        if isinstance(result, pc.Rejection):
            return None, rejection(result)
        if owner is None:  # 並行した同じ要求が先に保存した
            return None, saved_start(output_base, lineage_id, validated)
        if settings.read_plan is not None:
            owner._read_plan = settings.read_plan
        driver(owner)
        _, state, _, err = runtime._load_checkpoint_execution(directory)
        if err or state is None:
            raise runtime.PhaseStorageError("start state unavailable")
        return owner, ({"receipt": receipt_view(result), "receipts": receipts(state),
                        "status": state.status.value, "driver_dispatched": True}, 200)
    except Exception as exc:
        # receipt が残っていれば、同じ ID の再送は driver を動かさずその receipt を返す。
        _LOG.warning("typed scan start failed: %s", type(exc).__name__)
        if owner is not None:
            owner._persistence_failed = True
            owner._close_admission("persistence_failed")
            owner.close()
        return None, error("phase_storage_unavailable", 503)
