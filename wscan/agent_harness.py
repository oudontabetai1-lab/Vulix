"""Agent Browser の監督状態・証跡・再開を担う薄いハーネス。

browser-use はブラウザ操作 executor として残し、このモジュールが run 全体の
step budget、進展停止、coverage、checkpoint、証跡完全性を管理する。モデルや
ブラウザへ依存しないため、replay/unit test で状態遷移を再現できる。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import os
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields
from enum import Enum
from pathlib import Path
from typing import Iterable

from wscan import output_masks
from wscan.content_provenance import (
    detect_injection_signal_details, normalize_injection_signals,
)
from wscan.request_logger import _RE_JSON_TAIL, is_sensitive_header, redact_text, redact_url
from wscan.url_normalize import normalize_proxy_endpoint
from wscan.url_scope import is_sensitive_query_key, redact_config_url


STATE_FILENAME = "agent_state.json"
TRACE_FILENAME = "agent_steps.jsonl"
MANIFEST_FILENAME = "agent_manifest.json"
LLM_CALLS_FILENAME = "llm_calls.jsonl"
PROBE_ATTEMPTS_FILENAME = "probe_attempts.jsonl"
VERIFICATION_RESULTS_FILENAME = "verification_results.jsonl"
EVENTS_FILENAME = "agent_events.jsonl"
TOOL_CALLS_FILENAME = "agent_tool_calls.jsonl"
SCHEMA_VERSION = 1
SPEC_HASH_FORMAT_LEGACY = "legacy-sha256"
SPEC_HASH_FORMAT_SALTED = "scrypt-v2"
_INTERNAL_ID_KEYS = frozenset({
    "candidate_id",
    "work_id",
    "call_id",
    "probe_id",
    "verification_id",
    "event_id",
    "correlation_id",
    "step_id",
    "episode_id",
    "run_id",
    "scan_id",
    "head_id",
    "injection_point_id",
    "parent_step_id",
    "parent_hypothesis_id",
    "invocation_id",
})

# 1000 字超で切り詰めた文字列に付す番兵。切り詰めた候補 URL/payload は元の実行値と異なるため、
# resume 時に「要再発見」と判定して originating probe を再キューさせ、truncated prefix を実行
# 対象と誤認しないようにする。redaction と同じ「実行不能」シグナルとして扱う。
TRUNCATION_MARKER = "<wscan-truncated>"

_SENSITIVE_PLAN_KEY_TOKENS = (
    "cookie", "auth", "token", "pass", "pwd", "secret", "header",
    "credential", "api_key", "apikey", "sessionid", "session_id", "csrf", "xsrf",
)
_OPAQUE_BROWSER_SESSION_ID_RE = re.compile(r"bs_[0-9a-f]{32}")
_VALID_EXPLORATION_STATUSES = frozenset({"running", "paused", "stopped"})


def _is_opaque_browser_session_id(key: str, value) -> bool:
    """内部生成の BrowserSession 相関 ID（bs_<32hex>）だけを安全とみなす。"""
    return (
        str(key or "").strip().lower() == "session_id"
        and isinstance(value, str)
        and bool(_OPAQUE_BROWSER_SESSION_ID_RE.fullmatch(value))
    )


def _is_sensitive_plan_key(key: str) -> bool:
    low = str(key or "").strip().lower()
    if not low:
        return False
    return (
        any(tok in low for tok in _SENSITIVE_PLAN_KEY_TOKENS)
        or is_sensitive_header(low)
        or is_sensitive_query_key(low)
    )


def _strip_sensitive_keys_recursive(value):
    if isinstance(value, Mapping):
        return {
            str(k): _strip_sensitive_keys_recursive(v)
            for k, v in value.items()
            if _is_opaque_browser_session_id(str(k), v) or not _is_sensitive_plan_key(str(k))
        }
    if isinstance(value, (list, tuple)):
        return [_strip_sensitive_keys_recursive(item) for item in value]
    return value


def _sanitize_loaded_exploration_plan(raw_plan) -> dict:
    """checkpoint から読み込んだ exploration_plan の破損値を安全な既定値へ正規化する。"""
    if not isinstance(raw_plan, dict):
        return {}
    cleaned = _strip_sensitive_keys_recursive(raw_plan)
    if "items" in cleaned:
        raw_items = cleaned["items"]
        cleaned["items"] = [dict(item) for item in raw_items if isinstance(item, dict)] if isinstance(raw_items, list) else []
    if "human_confirmations" in cleaned:
        raw_confs = cleaned["human_confirmations"]
        cleaned["human_confirmations"] = [dict(c) for c in raw_confs if isinstance(c, dict)] if isinstance(raw_confs, list) else []
    if "status" in cleaned:
        raw_status = cleaned["status"]
        if not isinstance(raw_status, str) or raw_status not in _VALID_EXPLORATION_STATUSES:
            cleaned.pop("status", None)
    return cleaned


def _redact_bounded(text: str, limit: int = 1000) -> str:
    """機微値を**切り詰めより先に**伏せてから limit 字に収める（純粋）。

    先に切ると JSON 秘密の閉じ引用符が境界の外に出て redact_text が一致せず、値の先頭が永続化される。
    巨大な敵対文字列を丸ごと regex に渡さないよう limit×8 字の先頭だけを伏字化し、その範囲でも
    閉じない値は境界で開いたままの機微フィールドとして末尾ごと伏せる。
    """
    # 登録値は全文に当てる（先に切ると、長い値の断片が残る）。
    head = redact_text(output_masks.mask(text)[: limit * 8])[:limit]
    return _RE_JSON_TAIL.sub(lambda m: m.group(1) + '"<redacted>', head)


class AgentRunStatus(str, Enum):
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    EVIDENCE_INCOMPLETE = "evidence_incomplete"
    CANCELLED = "cancelled"


class AgentPhase(str, Enum):
    INITIALIZING = "initializing"
    AUTHENTICATING = "authenticating"
    RECONNING = "reconning"
    SCHEDULING = "scheduling"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    CHECKPOINTING = "checkpointing"
    FINALIZING = "finalizing"


VALID_PHASE_TRANSITIONS: dict[AgentPhase, frozenset[AgentPhase]] = {
    AgentPhase.INITIALIZING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.RECONNING,
        AgentPhase.SCHEDULING,
        AgentPhase.EXECUTING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.AUTHENTICATING: frozenset({
        AgentPhase.RECONNING,
        AgentPhase.SCHEDULING,
        AgentPhase.EXECUTING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.RECONNING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.SCHEDULING,
        AgentPhase.EXECUTING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.SCHEDULING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.RECONNING,
        AgentPhase.EXECUTING,
        AgentPhase.VERIFYING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.EXECUTING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.RECONNING,
        AgentPhase.VERIFYING,
        AgentPhase.CHECKPOINTING,
        AgentPhase.SCHEDULING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.VERIFYING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.RECONNING,
        AgentPhase.CHECKPOINTING,
        AgentPhase.SCHEDULING,
        AgentPhase.EXECUTING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.CHECKPOINTING: frozenset({
        AgentPhase.AUTHENTICATING,
        AgentPhase.RECONNING,
        AgentPhase.SCHEDULING,
        AgentPhase.EXECUTING,
        AgentPhase.VERIFYING,
        AgentPhase.FINALIZING,
    }),
    AgentPhase.FINALIZING: frozenset(),
}


class AgentRole(str, Enum):
    AUTHENTICATOR = "authenticator"
    EXPLORER = "explorer"
    PROBE_SPECIALIST = "probe_specialist"
    VERIFIER = "verifier"
    ADVERSARIAL_REVIEWER = "adversarial_reviewer"


class WorkStatus(str, Enum):
    PLANNED = "planned"
    RUNNING = "running"
    ATTEMPTED = "attempted"
    CANDIDATE = "candidate"
    VERIFY_PENDING = "verify_pending"
    REPRODUCED = "reproduced"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"
    TRANSIENT_FAILURE = "transient_failure"
    SCOPE_BLOCKED = "scope_blocked"
    UNREACHABLE = "unreachable"
    CANCELLED = "cancelled"
    COMPLETE = "complete"
    BLOCKED = "blocked"
    FAILED = "failed"


TERMINAL_WORK_STATUSES: frozenset[WorkStatus] = frozenset({
    WorkStatus.REPRODUCED,
    WorkStatus.REJECTED,
    WorkStatus.INCONCLUSIVE,
    WorkStatus.SCOPE_BLOCKED,
    WorkStatus.UNREACHABLE,
    WorkStatus.CANCELLED,
    WorkStatus.COMPLETE,
    WorkStatus.BLOCKED,
    WorkStatus.FAILED,
})


VALID_WORK_STATUS_TRANSITIONS: dict[WorkStatus, frozenset[WorkStatus]] = {
    WorkStatus.PLANNED: frozenset({
        WorkStatus.RUNNING,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.FAILED,
        WorkStatus.SCOPE_BLOCKED,
        WorkStatus.BLOCKED,
        WorkStatus.UNREACHABLE,
        WorkStatus.CANCELLED,
    }),
    WorkStatus.RUNNING: frozenset({
        WorkStatus.PLANNED,
        WorkStatus.ATTEMPTED,
        WorkStatus.CANDIDATE,
        WorkStatus.VERIFY_PENDING,
        WorkStatus.REPRODUCED,
        WorkStatus.REJECTED,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.TRANSIENT_FAILURE,
        WorkStatus.SCOPE_BLOCKED,
        WorkStatus.BLOCKED,
        WorkStatus.UNREACHABLE,
        WorkStatus.CANCELLED,
        WorkStatus.COMPLETE,
        WorkStatus.FAILED,
    }),
    WorkStatus.ATTEMPTED: frozenset({
        WorkStatus.CANDIDATE,
        WorkStatus.VERIFY_PENDING,
        WorkStatus.REPRODUCED,
        WorkStatus.REJECTED,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.TRANSIENT_FAILURE,
        WorkStatus.CANCELLED,
        WorkStatus.COMPLETE,
    }),
    WorkStatus.CANDIDATE: frozenset({
        WorkStatus.VERIFY_PENDING,
        WorkStatus.REPRODUCED,
        WorkStatus.REJECTED,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.CANCELLED,
        WorkStatus.COMPLETE,
    }),
    WorkStatus.VERIFY_PENDING: frozenset({
        WorkStatus.RUNNING,
        WorkStatus.REPRODUCED,
        WorkStatus.REJECTED,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.TRANSIENT_FAILURE,
        WorkStatus.CANCELLED,
        WorkStatus.COMPLETE,
    }),
    WorkStatus.TRANSIENT_FAILURE: frozenset({
        WorkStatus.PLANNED,
        WorkStatus.RUNNING,
        WorkStatus.INCONCLUSIVE,
        WorkStatus.FAILED,
        WorkStatus.CANCELLED,
    }),
    WorkStatus.INCONCLUSIVE: frozenset({
        WorkStatus.PLANNED,
        WorkStatus.RUNNING,
        WorkStatus.COMPLETE,
        WorkStatus.CANCELLED,
    }),
    WorkStatus.REPRODUCED: frozenset(),
    WorkStatus.REJECTED: frozenset(),
    WorkStatus.SCOPE_BLOCKED: frozenset(),
    WorkStatus.UNREACHABLE: frozenset(),
    WorkStatus.CANCELLED: frozenset(),
    WorkStatus.COMPLETE: frozenset(),
    WorkStatus.BLOCKED: frozenset(),
    WorkStatus.FAILED: frozenset(),
}


@dataclass
class AgentWorkItem:
    work_id: str
    role: AgentRole
    target: str
    check_type: str = ""
    status: WorkStatus = WorkStatus.PLANNED
    attempts: int = 0
    summary: str = ""
    rejection_reason: str = ""
    evidence_ids: tuple[str, ...] = ()
    parent_hypothesis_id: str = ""
    correlation_id: str = ""

    def transition_to(
        self,
        new_status: WorkStatus | str,
        *,
        force: bool = False,
        summary: str = "",
        rejection_reason: str = "",
    ) -> None:
        target = WorkStatus(new_status)
        if target == self.status:
            if summary:
                self.summary = summary
            if rejection_reason:
                self.rejection_reason = rejection_reason
            return
        if not force:
            allowed = VALID_WORK_STATUS_TRANSITIONS.get(self.status, frozenset())
            if target not in allowed:
                raise ValueError(
                    f"Invalid work status transition: {self.status.value} -> {target.value}"
                )
        self.status = target
        if summary:
            self.summary = summary
        if rejection_reason:
            self.rejection_reason = rejection_reason

    def to_dict(self) -> dict:
        data = asdict(self)
        data["role"] = self.role.value
        data["status"] = self.status.value
        data["evidence_ids"] = list(self.evidence_ids)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "AgentWorkItem":
        values = dict(data)
        role = values.get("role", "explorer")
        if isinstance(role, str):
            try:
                values["role"] = AgentRole(role)
            except ValueError as exc:
                raise ValueError(f"invalid work item role: {role}") from exc
        status = values.get("status", "planned")
        if isinstance(status, str):
            try:
                values["status"] = WorkStatus(status)
            except ValueError as exc:
                raise ValueError(f"invalid work item status: {status}") from exc
        evidence_ids = values.get("evidence_ids", ())
        if isinstance(evidence_ids, (list, tuple)):
            values["evidence_ids"] = tuple(str(x) for x in evidence_ids)
        else:
            values["evidence_ids"] = ()
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in values.items() if k in known})


def _require_ascii_str(
    value: Any, field_name: str, *, allow_empty: bool = False
) -> str:
    """checkpoint の文字列フィールドの型と ASCII 性を検証する（不正なら ValueError）。"""
    if not isinstance(value, str):
        raise ValueError(f"Agent resume state has invalid {field_name}")
    if not allow_empty and not value:
        raise ValueError(f"Agent resume state is missing {field_name}")
    if not value.isascii():
        raise ValueError(f"Agent resume state has invalid {field_name}")
    return value


def _auth_fingerprint(material: str, salt: str) -> str:
    """認証秘密の resume 照合用フィンガープリント（純粋）。

    per-run salt 付き scrypt。salt は state に保存されるため辞書攻撃そのものは防げないが、scrypt の
    コストで低エントロピー password のオフライン総当たりを高価にし、run 間の事前計算も無効化する。
    秘密が無い run は空文字（照合は空同士で一致）。
    """
    if not material:
        return ""
    salt_str = _require_ascii_str(salt, "auth_salt", allow_empty=True)
    return hashlib.scrypt(
        material.encode("utf-8"), salt=bytes.fromhex(salt_str), n=2 ** 14, r=8, p=1, dklen=32,
    ).hex()


class RuntimeProfile(str, Enum):
    MINIMAL = "minimal"
    STANDARD = "standard"
    EXPERIMENTAL = "experimental"


@dataclass(frozen=True)
class RuntimeProfileSpec:
    """profile ごとの実験機能と budget の上限。None は「設定値に従う」。

    scope・認証・secret・証跡のガードと決定論 scanner ツールは profile に依存しない
    （どの profile でも弱めない）。
    """
    grounding_tools: bool | None
    jit_context: bool | None
    information_gain_shadow: bool | None
    max_steps_cap: int = 0  # 0 = 上限なし
    experience_memory: bool | None = None


RUNTIME_PROFILES: dict[RuntimeProfile, RuntimeProfileSpec] = {
    # 実験機能をすべて外し、budget をダッシュボード既定（50）までに抑える。
    RuntimeProfile.MINIMAL: RuntimeProfileSpec(False, False, False, max_steps_cap=50, experience_memory=False),
    # 既定。従来どおり各フラグの設定値をそのまま使う（挙動を変えない）。
    RuntimeProfile.STANDARD: RuntimeProfileSpec(None, None, None),
    # 実験機能をすべて有効にする（A/B 評価用）。
    RuntimeProfile.EXPERIMENTAL: RuntimeProfileSpec(True, True, True, experience_memory=True),
}


def parse_runtime_profile(value) -> RuntimeProfile:
    """空は standard。未知の値は ValueError（入力エラー）。"""
    text = str(value or "").strip().lower() or RuntimeProfile.STANDARD.value
    try:
        return RuntimeProfile(text)
    except ValueError:
        raise ValueError(
            "agent runtime profile must be one of: "
            + ", ".join(p.value for p in RuntimeProfile)
        ) from None


def resolve_runtime_options(
    profile,
    *,
    grounding_tools: bool,
    agent_jit_context: bool,
    information_gain_shadow: bool,
    max_steps: int,
    experience_memory: bool = False,
) -> dict:
    """profile を設定値へ適用した実効値を返す（純粋）。"""
    spec = RUNTIME_PROFILES[parse_runtime_profile(profile)]

    def pick(forced, configured):
        return bool(configured) if forced is None else forced

    steps = int(max_steps)
    if spec.max_steps_cap:
        steps = min(steps, spec.max_steps_cap)
    return {
        "grounding_tools": pick(spec.grounding_tools, grounding_tools),
        "agent_jit_context": pick(spec.jit_context, agent_jit_context),
        "information_gain_shadow": pick(spec.information_gain_shadow, information_gain_shadow),
        "max_steps": steps,
        "experience_memory": pick(spec.experience_memory, experience_memory),
    }


# ── 型付きのツール呼び出し・結果・episode 終了 ───────────────────────────────

class OutcomeStatus(str, Enum):
    """ツール結果と episode の共通状態。completed だけが成功。"""
    ATTEMPTED = "attempted"   # 受け付けたが未実行（キュー投入など）
    EXECUTED = "executed"     # 実行し結果を得た（陰性を含む）
    COMPLETED = "completed"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    FAILED = "failed"


class EpisodeEndReason(str, Enum):
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    LOOP_DETECTED = "loop_detected"
    AUTH_FAILED = "auth_failed"
    ERROR = "error"
    INCOMPLETE = "incomplete"


# 既存ツール（scanner ツール・grounding ツール）の status 文字列 → 共通状態
_TOOL_STATUS_MAP: dict[str, OutcomeStatus] = {
    "completed": OutcomeStatus.COMPLETED,
    "complete": OutcomeStatus.COMPLETED,
    "confirmed": OutcomeStatus.COMPLETED,
    "reproduced": OutcomeStatus.COMPLETED,
    "matched": OutcomeStatus.EXECUTED,
    "no_match": OutcomeStatus.EXECUTED,
    "rejected": OutcomeStatus.EXECUTED,
    "supported": OutcomeStatus.EXECUTED,
    "planned": OutcomeStatus.ATTEMPTED,
    "already_scheduled": OutcomeStatus.ATTEMPTED,
    "inconclusive": OutcomeStatus.PARTIAL,
    "evidence_missing": OutcomeStatus.PARTIAL,
    "blocked": OutcomeStatus.BLOCKED,
    "denied": OutcomeStatus.BLOCKED,
    "unsupported": OutcomeStatus.BLOCKED,
    "failed": OutcomeStatus.FAILED,
    "timeout": OutcomeStatus.FAILED,
    "error": OutcomeStatus.FAILED,
}


def tool_outcome_status(raw_status) -> OutcomeStatus:
    """ツールが返す status 文字列を共通状態へ写す。無しは executed、未知は partial（成功扱いしない）。"""
    text = str(raw_status or "").strip().lower()
    if not text:
        return OutcomeStatus.EXECUTED
    return _TOOL_STATUS_MAP.get(text, OutcomeStatus.PARTIAL)


@dataclass(frozen=True)
class ToolInvocation:
    """実行前の提案（引数は redaction 済み）。"""
    invocation_id: str
    tool_name: str
    arguments: dict
    episode_id: str = ""
    correlation_id: str = ""
    run_id: str = ""

    def to_dict(self) -> dict:
        return {"kind": "invocation", **asdict(self)}


@dataclass(frozen=True)
class ToolResult:
    """実行後の結果。提案（ToolInvocation）とは別に記録する。"""
    invocation_id: str
    tool_name: str
    status: OutcomeStatus
    reason: str = ""
    evidence_refs: tuple[str, ...] = ()
    episode_id: str = ""
    correlation_id: str = ""
    run_id: str = ""

    def to_dict(self) -> dict:
        return {"kind": "result", **asdict(self), "status": self.status.value}


@dataclass(frozen=True)
class EpisodeOutcome:
    episode_id: str
    work_id: str
    role: str
    status: OutcomeStatus
    reason: EpisodeEndReason
    steps_used: int = 0
    step_budget: int = 0
    evidence_refs: tuple[str, ...] = ()
    detail: str = ""
    run_id: str = ""
    correlation_id: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        data["reason"] = self.reason.value
        data["evidence_refs"] = list(self.evidence_refs)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "EpisodeOutcome":
        return cls(
            episode_id=str(data.get("episode_id", "")),
            work_id=str(data.get("work_id", "")),
            role=str(data.get("role", "")),
            status=OutcomeStatus(data.get("status", OutcomeStatus.FAILED.value)),
            reason=EpisodeEndReason(data.get("reason", EpisodeEndReason.ERROR.value)),
            steps_used=int(data.get("steps_used", 0) or 0),
            step_budget=int(data.get("step_budget", 0) or 0),
            evidence_refs=tuple(str(x) for x in data.get("evidence_refs", ()) or ()),
            detail=str(data.get("detail", "")),
            run_id=str(data.get("run_id", "")),
            correlation_id=str(data.get("correlation_id", "")),
        )


def classify_episode_end(
    *,
    history_success: bool,
    completion_claimed: bool,
    stop_reason: str = "",
    error: str = "",
    is_authenticator: bool = False,
    auth_verified: bool = True,
    steps_used: int = 0,
    step_budget: int = 0,
) -> tuple[OutcomeStatus, EpisodeEndReason]:
    """episode の終了状態と理由を決める（純粋）。完了マーカーの自己申告だけでは completed にしない。"""
    if error:
        return OutcomeStatus.FAILED, EpisodeEndReason.ERROR
    if stop_reason == "loop_detected":
        return OutcomeStatus.PARTIAL, EpisodeEndReason.LOOP_DETECTED
    succeeded = history_success and completion_claimed
    if is_authenticator and not (succeeded and auth_verified):
        return OutcomeStatus.PARTIAL, EpisodeEndReason.AUTH_FAILED
    if succeeded:
        return OutcomeStatus.COMPLETED, EpisodeEndReason.COMPLETED
    if stop_reason == "budget_exhausted" or (step_budget and steps_used >= step_budget):
        return OutcomeStatus.PARTIAL, EpisodeEndReason.BUDGET_EXHAUSTED
    return OutcomeStatus.PARTIAL, EpisodeEndReason.INCOMPLETE


def unsettled_episodes(outcomes: Iterable[dict]) -> list[str]:
    """work ごとの最後の episode が completed でないものの理由（`role:reason`）。

    再試行で同じ work が後から完了した場合は最後の結果を正とする。
    """
    last: dict[str, dict] = {}
    for item in outcomes:
        key = str(item.get("work_id") or item.get("episode_id") or "")
        last[key] = item
    return [
        f"{item.get('role', '')}:{item.get('reason', '')}"
        for item in last.values()
        if item.get("status") != OutcomeStatus.COMPLETED.value
    ]


@dataclass(frozen=True)
class AgentRunSpec:
    mode: str
    target_url: str
    target_urls: tuple[str, ...]
    access_urls: tuple[str, ...]
    exclude_urls: tuple[str, ...]
    exclude_fields: tuple[str, ...]
    checks: tuple[str, ...]
    provider: str
    model: str
    max_steps: int
    auth_context_hash: str = ""
    proxy: str = ""
    profile: str = RuntimeProfile.STANDARD.value
    execution_profile: str = "agent"

    def __post_init__(self) -> None:
        from wscan.permission_boundary import parse_execution_profile
        object.__setattr__(self, "profile", parse_runtime_profile(self.profile).value)
        object.__setattr__(
            self,
            "execution_profile",
            parse_execution_profile(self.execution_profile).value,
        )
        if self.max_steps < 1:
            raise ValueError("max_steps must be at least 1")
        if not str(self.provider).strip():
            raise ValueError("provider must be configured explicitly")
        if not str(self.model).strip():
            raise ValueError("model must be configured explicitly")
        if self.proxy:
            object.__setattr__(
                self, "proxy", normalize_proxy_endpoint(self.proxy)
            )

    def to_dict(self) -> dict:
        return asdict(self)

    def _hash_payload(
        self,
        *,
        redact_urls: bool,
        auth_context_hash: str | None = None,
    ) -> str:
        data = self.to_dict()
        # standard / agent は hash に含めない（導入前の checkpoint を resume できるように）
        if data.get("profile") == RuntimeProfile.STANDARD.value:
            data.pop("profile")
        if data.get("execution_profile") == "agent":
            data.pop("execution_profile")
        if auth_context_hash is not None:
            data["auth_context_hash"] = auth_context_hash
        if redact_urls:
            data["target_url"] = redact_config_url(self.target_url)
            data["target_urls"] = [redact_config_url(u) for u in self.target_urls]
            data["access_urls"] = [redact_config_url(u) for u in self.access_urls]
            data["exclude_urls"] = [redact_config_url(u) for u in self.exclude_urls]
        return json.dumps(
            data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )

    @property
    def spec_hash(self) -> str:
        """URL 資格情報を除いた決定論ハッシュ（無塩 SHA-256 へ URL 秘密を入れない）。"""
        payload = self._hash_payload(redact_urls=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def legacy_spec_hash(self, *, auth_context_hash: str | None = None) -> str:
        """旧形式（修正前 checkpoint）の照合専用。新規保存には使わない。"""
        payload = self._hash_payload(
            redact_urls=False, auth_context_hash=auth_context_hash
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def salted_spec_hash(self, salt: str) -> str:
        """per-run salt 付き scrypt による resume 同一性ハッシュ（URL 資格情報も含む）。"""
        if not salt:
            raise ValueError("salt is required for salted spec_hash")
        payload = "wscan-agent-spec-v2\0" + self._hash_payload(redact_urls=False)
        return _auth_fingerprint(payload, salt)


@dataclass
class AgentRunState:
    run_id: str
    spec_hash: str
    spec_hash_format: str = SPEC_HASH_FORMAT_LEGACY
    status: AgentRunStatus = AgentRunStatus.RUNNING
    phase: AgentPhase = AgentPhase.INITIALIZING
    consumed_steps: int = 0
    visited_urls: list[str] = field(default_factory=list)
    tested_targets: list[str] = field(default_factory=list)
    coverage_gaps: list[str] = field(default_factory=list)
    reviewer_gaps: list[str] = field(default_factory=list)
    hypotheses_count: int = 0
    repeated_steps: int = 0
    stop_reason: str = ""
    last_error: str = ""
    evidence_errors: list[str] = field(default_factory=list)
    checkpoint_generation: int = 0
    work_queue: list[AgentWorkItem] = field(default_factory=list)
    hypotheses: list[dict] = field(default_factory=list)
    scanner_evidence: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    guard_records: list[dict] = field(default_factory=list)
    # 認証秘密の resume 同一性。per-run salt 付き scrypt（_auth_fingerprint）で、spec_hash には
    # 秘密を入れない（無塩 SHA-256 だと artifact から低エントロピー password を辞書攻撃できる）。
    auth_salt: str = ""
    auth_fingerprint: str = ""
    notes: dict = field(default_factory=dict)
    # EpisodeOutcome.to_dict() の列（古い checkpoint には無い＝空）
    episode_outcomes: list[dict] = field(default_factory=list)
    # 探索 Planner の checkpoint。旧 checkpoint は空で読み込む。
    exploration_plan: dict = field(default_factory=dict)
    llm_usage: dict = field(default_factory=dict)
    # 正常入力値の開始時スナップショット（伏字済み・秘密実値なし）。旧 checkpoint は None。
    test_values: dict | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        data["phase"] = self.phase.value
        data["work_queue"] = [item.to_dict() for item in self.work_queue]
        data["schema_version"] = SCHEMA_VERSION
        if self.spec_hash_format == SPEC_HASH_FORMAT_LEGACY:
            data.pop("spec_hash_format", None)
        if not self.notes:
            data.pop("notes", None)
        if not self.llm_usage:
            data.pop("llm_usage", None)
        if self.test_values is None:
            data.pop("test_values", None)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "AgentRunState":
        if data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported agent checkpoint schema")
        values = dict(data)
        values.pop("schema_version", None)
        if "spec_hash_format" not in values:
            values["spec_hash_format"] = SPEC_HASH_FORMAT_LEGACY
        elif values["spec_hash_format"] != SPEC_HASH_FORMAT_SALTED:
            raise ValueError("unsupported agent checkpoint spec_hash_format")
        values["spec_hash"] = _require_ascii_str(values.get("spec_hash"), "spec_hash")
        values["auth_salt"] = _require_ascii_str(
            values.get("auth_salt", ""), "auth_salt", allow_empty=True
        )
        values["auth_fingerprint"] = _require_ascii_str(
            values.get("auth_fingerprint", ""), "auth_fingerprint", allow_empty=True
        )
        values["reviewer_gaps"] = values.get("reviewer_gaps", [])
        values["exploration_plan"] = _sanitize_loaded_exploration_plan(values.get("exploration_plan"))
        values["status"] = AgentRunStatus(values.get("status", "running"))
        values["phase"] = AgentPhase(values.get("phase", "initializing"))
        values["work_queue"] = [
            AgentWorkItem.from_dict(item) for item in values.get("work_queue", [])
        ]
        scanner_evidence = values.get("scanner_evidence", [])
        values["scanner_evidence"] = scanner_evidence if isinstance(scanner_evidence, list) else []
        events = values.get("events", [])
        values["events"] = events if isinstance(events, list) else []
        raw_notes = values.get("notes")
        notes_discarded = 0
        if isinstance(raw_notes, dict) and raw_notes:
            from wscan.agent_jit_context import AgentStructuredNotes
            parsed_notes = AgentStructuredNotes.from_dict(raw_notes)
            values["notes"] = parsed_notes.to_dict()
            notes_discarded = parsed_notes.discarded
        else:
            values["notes"] = {}
        known = {f.name for f in fields(cls)}
        state = cls(**{k: v for k, v in values.items() if k in known})
        # 破棄したノート数は field にしない（checkpoint を変えない）。harness が observability へ渡す
        state.notes_discarded = notes_discarded
        return state


@dataclass(frozen=True)
class AgentStepRecord:
    run_id: str
    episode_id: str
    step_id: str
    global_step: int
    phase: str
    current_url: str
    proposed_actions: tuple[str, ...]
    executed_actions: tuple[str, ...]
    blocked_count: int
    repeat_signature: str
    repeated: bool
    timestamp: float
    execution_status: str = "unconfirmed"
    work_id: str = ""
    correlation_id: str = ""
    parent_step_id: str = ""
    llm_call_ids: tuple[str, ...] = ()
    probe_attempt_ids: tuple[str, ...] = ()
    hypothesis_ids: tuple[str, ...] = ()
    injection_signals: tuple[dict, ...] = ()
    injection_signals_discarded_count: int = 0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["llm_call_ids"] = list(self.llm_call_ids)
        data["probe_attempt_ids"] = list(self.probe_attempt_ids)
        data["hypothesis_ids"] = list(self.hypothesis_ids)
        data["injection_signals"], data["injection_signals_discarded_count"] = (
            normalize_injection_signals(
                self.injection_signals,
                previously_discarded=self.injection_signals_discarded_count,
            )
        )
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "AgentStepRecord":
        values = dict(data)
        values["injection_signals"], values["injection_signals_discarded_count"] = (
            normalize_injection_signals(
                values.get("injection_signals", ()),
                previously_discarded=values.get("injection_signals_discarded_count", 0),
            )
        )
        values["injection_signals"] = tuple(values["injection_signals"])
        for k in ("proposed_actions", "executed_actions", "llm_call_ids", "probe_attempt_ids", "hypothesis_ids", "injection_signals"):
            if k in values and isinstance(values[k], (list, tuple)):
                values[k] = tuple(values[k])
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in values.items() if k in known})


@dataclass(frozen=True)
class AgentLLMCallRecord:
    call_id: str
    run_id: str
    episode_id: str = ""
    step_id: str = ""
    work_id: str = ""
    correlation_id: str = ""
    role: str = ""
    provider: str = ""
    model: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_seconds: float = 0.0
    status: str = "ok"
    error: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "AgentLLMCallRecord":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass(frozen=True)
class AgentProbeAttemptRecord:
    probe_id: str
    run_id: str
    episode_id: str = ""
    step_id: str = ""
    work_id: str = ""
    correlation_id: str = ""
    target_url: str = ""
    check_type: str = ""
    payload: str = ""
    status: str = "sent"
    response_status: int = 0
    evidence_id: str = ""
    binding: dict = field(default_factory=dict)
    binding_digest: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "AgentProbeAttemptRecord":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass(frozen=True)
class AgentVerificationRecord:
    verification_id: str
    run_id: str
    candidate_id: str
    scan_id: str = ""
    head_id: str = ""
    injection_point_id: str = ""
    episode_id: str = ""
    step_id: str = ""
    work_id: str = ""
    correlation_id: str = ""
    reproduced: bool = False
    status: str = "inconclusive"
    method: str = "dynamic_replay"
    evidence_ids: tuple[str, ...] = ()
    rejection_reason: str = ""
    deterministic_confirmed: bool = False
    binding: dict = field(default_factory=dict)
    binding_digest: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["evidence_ids"] = list(self.evidence_ids)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "AgentVerificationRecord":
        values = dict(data)
        evidence_ids = values.get("evidence_ids", ())
        if isinstance(evidence_ids, (list, tuple)):
            values["evidence_ids"] = tuple(str(x) for x in evidence_ids)
        else:
            values["evidence_ids"] = ()
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in values.items() if k in known})


@dataclass(frozen=True)
class AgentDispatchEvent:
    event_id: str
    run_id: str
    event_type: str  # "tool_request", "authorization_decision", "dispatch_start", "dispatch_end", "work_terminal_status", "executed_scanner_work"
    tool_name: str
    correlation_id: str = ""
    work_id: str = ""
    episode_id: str = ""
    step_id: str = ""
    allowed: bool | None = None
    reason: str = ""
    status: str = ""
    terminal_status: str = ""
    executed_work_id: str = ""
    timestamp: float = 0.0
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "AgentDispatchEvent":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


def _unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values:
        value = str(raw or "").strip()
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _redact_action(value) -> str:
    """action を決定論的な redact 済み短文へ変換する。"""
    if hasattr(value, "model_dump"):
        try:
            value = value.model_dump(exclude_unset=True)
        except Exception:
            value = str(type(value).__name__)
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return _redact_bounded(text)


def step_signature(url: str, actions: Iterable[str], page_state: str = "") -> str:
    # page_state（観測 DOM の fingerprint）も含める。URL 固定の SPA ウィザード/カルーセル/ページ送りで
    # 同じ indexed click が DOM を進めているのに loop と誤判定し予算を残して打ち切るのを防ぐ。
    payload = json.dumps(
        {"url": redact_url(str(url or "").rstrip("/")), "actions": list(actions),
         "page_state": str(page_state or "")},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()


class AgentHarness:
    """Agent run の append-only trace と atomic checkpoint を管理する。"""

    def __init__(
        self,
        output_dir: str | Path,
        spec: AgentRunSpec,
        *,
        resume: bool = False,
        repeat_threshold: int = 3,
        secret_values: Iterable[str] = (),
        auth_secret_material: str = "",
        legacy_auth_context_hash: str | None = None,
        legacy_auth_secret_material: str | None = None,
        agent_jit_context: bool = False,
        information_gain_shadow: bool = False,
        phase_owner: object = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.spec = spec
        self.phase_owner = phase_owner
        self.repeat_threshold = max(2, int(repeat_threshold))
        self.agent_jit_context = bool(agent_jit_context)
        # 情報利得ランキングの観測のみ（実際の work 順序は変えない）。内部設定・既定 off
        self.information_gain_shadow = bool(information_gain_shadow)
        self.state_path = self.output_dir / STATE_FILENAME
        self.trace_path = self.output_dir / TRACE_FILENAME
        self.manifest_path = self.output_dir / MANIFEST_FILENAME
        self.llm_calls_path = self.output_dir / LLM_CALLS_FILENAME
        self.probe_attempts_path = self.output_dir / PROBE_ATTEMPTS_FILENAME
        self.verification_results_path = self.output_dir / VERIFICATION_RESULTS_FILENAME
        self.events_path = self.output_dir / EVENTS_FILENAME
        self.tool_calls_path = self.output_dir / TOOL_CALLS_FILENAME
        self._base_consumed = 0
        self._last_signature = None
        self._last_episode_id = None
        self._same_signature_count = 0
        self._episode_local_steps: dict[str, int] = {}
        self.episode_tool_statuses: dict[str, list[str]] = {}
        self._authorized_deterministic_candidate: str | None = None
        self._evidence_failed = False
        self._secret_values = tuple(sorted(
            {str(value) for value in secret_values if str(value)}, key=len, reverse=True
        ))

        self.notes_discarded = 0
        migrate_legacy_spec_hash = False
        if resume:
            self.state = self._load_state()
            self.notes_discarded = getattr(self.state, "notes_discarded", 0)
            if self.state.spec_hash_format == SPEC_HASH_FORMAT_SALTED:
                # 新形式は salt 付き scrypt でのみ照合する（旧形式へ格下げしない）。
                state_salt = _require_ascii_str(self.state.auth_salt, "auth_salt")
                state_spec_hash = _require_ascii_str(self.state.spec_hash, "spec_hash")
                state_auth_fp = _require_ascii_str(
                    self.state.auth_fingerprint, "auth_fingerprint", allow_empty=True
                )
                try:
                    bytes.fromhex(state_salt)
                except ValueError as exc:
                    raise ValueError("Agent resume state has invalid auth_salt") from exc
                expected_spec_hash = spec.salted_spec_hash(state_salt)
                if not hmac.compare_digest(state_spec_hash, expected_spec_hash):
                    raise ValueError(
                        "Agent resume spec mismatch: target/provider/model/checks/max_steps "
                        "must match the original run"
                    )
                expected_auth_fp = _auth_fingerprint(auth_secret_material, state_salt)
                if not hmac.compare_digest(state_auth_fp, expected_auth_fp):
                    raise ValueError(
                        "Agent resume auth mismatch: credentials/headers must match the original run"
                    )
            elif self.state.spec_hash_format == SPEC_HASH_FORMAT_LEGACY:
                # 修正前の旧形式 checkpoint は旧方式で照合し、一致したら保存前に新形式へ移行する。
                state_spec_hash = _require_ascii_str(self.state.spec_hash, "spec_hash")
                state_salt = _require_ascii_str(
                    self.state.auth_salt, "auth_salt", allow_empty=True
                )
                state_auth_fp = _require_ascii_str(
                    self.state.auth_fingerprint, "auth_fingerprint", allow_empty=True
                )
                expected_legacy_spec = spec.legacy_spec_hash(
                    auth_context_hash=legacy_auth_context_hash
                )
                if not hmac.compare_digest(state_spec_hash, expected_legacy_spec):
                    raise ValueError(
                        "Agent resume spec mismatch: target/provider/model/checks/max_steps "
                        "must match the original run"
                    )
                legacy_material = (
                    auth_secret_material
                    if legacy_auth_secret_material is None
                    else legacy_auth_secret_material
                )
                try:
                    expected_legacy_auth = _auth_fingerprint(legacy_material, state_salt)
                except ValueError as exc:
                    raise ValueError("Agent resume state has invalid auth_salt") from exc
                if not hmac.compare_digest(state_auth_fp, expected_legacy_auth):
                    raise ValueError(
                        "Agent resume auth mismatch: credentials/headers must match the original run"
                    )
                migrate_legacy_spec_hash = True
            else:
                raise ValueError("Agent resume state has unsupported spec_hash_format")
            self._base_consumed = self.state.consumed_steps
            if self.remaining_steps <= 0:
                raise ValueError("Agent resume has no remaining step budget")
            if migrate_legacy_spec_hash:
                # 旧ハッシュを state / manifest のどちらにも残さない。
                # checkpoint 保存より先に既存 manifest を原子的に書き換えることで、
                # 書き換え不能時は何も変えずに再開を断り、途中終了しても次の再開で直せる。
                new_salt = secrets.token_hex(16)
                new_spec_hash = spec.salted_spec_hash(new_salt)
                new_auth_fp = _auth_fingerprint(auth_secret_material, new_salt)
                self._migrate_legacy_manifest(new_spec_hash)
                self.state.auth_salt = new_salt
                self.state.spec_hash = new_spec_hash
                self.state.spec_hash_format = SPEC_HASH_FORMAT_SALTED
                self.state.auth_fingerprint = new_auth_fp
            prev_stop_reason = self.state.stop_reason
            plan = self.state.exploration_plan if isinstance(self.state.exploration_plan, dict) else {}
            plan_status = str(plan.get("status") or "")
            if plan_status == "stopped":
                restored_reason = prev_stop_reason or str(plan.get("next_reason") or "") or "human_stop"
                self.state.stop_reason = self._sanitize_stop_reason(restored_reason) or "human_stop"
                self.state.status = AgentRunStatus.CANCELLED
                plan["status"] = "stopped"
                plan["next_reason"] = self.state.stop_reason
                plan["remaining_budget"] = self.remaining_steps
                self.state.exploration_plan = self._sanitize_exploration_value(plan)
            else:
                self.state.status = AgentRunStatus.RUNNING
                self.state.stop_reason = ""
                if plan:
                    if plan_status in {"paused", "running"}:
                        plan["status"] = "running"
                    plan["remaining_budget"] = self.remaining_steps
                    self.state.exploration_plan = self._sanitize_exploration_value(plan)
            self.state.last_error = ""
            self.state.phase = AgentPhase.INITIALIZING
            for item in self.state.work_queue:
                if item.status == WorkStatus.RUNNING:
                    item.status = WorkStatus.PLANNED
            if self.agent_jit_context:
                self.reconstruct_resume_note(checkpoint=False)
        else:
            if self.phase_owner is None and (self.state_path.exists() or self.trace_path.exists()):
                raise ValueError(
                    "Agent output already contains harness state; use --resume or a new output directory"
                )
            salt = secrets.token_hex(16)
            self.state = AgentRunState(
                run_id=f"agent-{uuid.uuid4().hex}",
                spec_hash=spec.salted_spec_hash(salt),
                spec_hash_format=SPEC_HASH_FORMAT_SALTED,
                auth_salt=salt,
                auth_fingerprint=_auth_fingerprint(auth_secret_material, salt),
            )
        if not self.checkpoint() and migrate_legacy_spec_hash:
            raise ValueError(
                "Agent resume failed: could not persist migrated checkpoint state"
            )

    @property
    def remaining_steps(self) -> int:
        return max(0, self.spec.max_steps - self.state.consumed_steps)

    @property
    def session_consumed_steps(self) -> int:
        """今回の process で消費した step 数（resume 前の分を除く）。"""
        return max(0, self.state.consumed_steps - self._base_consumed)

    @property
    def should_stop(self) -> bool:
        return bool(self.state.stop_reason) or self.remaining_steps <= 0

    def _sanitize_stop_reason(self, reason: str) -> str:
        raw = self._redact_runtime(str(reason or ""))
        return _redact_bounded(redact_url(raw))

    def _sanitize_exploration_value(self, value, _key=None):
        if isinstance(value, Mapping):
            cleaned = {}
            for key, item in value.items():
                key_str = str(key)
                if _is_sensitive_plan_key(key_str) and not _is_opaque_browser_session_id(key_str, item):
                    continue
                cleaned[key_str] = self._sanitize_exploration_value(item, _key=key_str)
            return cleaned
        if isinstance(value, (list, tuple)):
            return [self._sanitize_exploration_value(item) for item in value]
        if isinstance(value, str):
            redacted_full = redact_url(self._redact_runtime(value))
            text = _redact_bounded(redacted_full)
            if len(redacted_full) > 1000:
                text = f"{text}{TRUNCATION_MARKER}"
            return text
        return value

    def save_exploration_plan(self, plan: dict) -> None:
        """既存の探索計画とマージし、完了済み項目の不変性と秘匿化を保って checkpoint に保存する。"""
        if not isinstance(plan, dict):
            raise TypeError("exploration plan must be a mapping")
        from wscan.exploration_planner import (
            _merge_confirmations,
            exploration_item_id,
            sanitize_exploration_target,
        )

        if "items" in plan and not isinstance(plan["items"], list):
            raise ValueError("exploration plan items must be a list")

        existing_plan = (
            dict(self.state.exploration_plan)
            if isinstance(self.state.exploration_plan, dict)
            else {}
        )
        merged_plan = dict(existing_plan)
        for key, value in plan.items():
            if key in {"items", "human_confirmations", "remaining_budget"}:
                continue
            merged_plan[key] = value

        merged_items: dict[str, dict] = {}
        existing_items = existing_plan.get("items", []) if isinstance(existing_plan.get("items"), list) else []
        for prev in existing_items:
            if not isinstance(prev, dict):
                continue
            safe_prev = dict(prev)
            safe_target = sanitize_exploration_target(self._redact_runtime(str(safe_prev.get("target") or "")))
            raw_id = str(safe_prev.get("item_id") or "").strip()
            if not safe_target and not raw_id:
                continue
            key = exploration_item_id(safe_target, fallback_key=raw_id)
            safe_prev["target"] = safe_target
            safe_prev["item_id"] = key
            if key not in merged_items or merged_items[key].get("status") != "complete":
                merged_items[key] = safe_prev

        incoming_items = plan.get("items", []) if "items" in plan else []
        for item in incoming_items:
            if not isinstance(item, dict):
                continue
            safe_item = dict(item)
            safe_target = sanitize_exploration_target(self._redact_runtime(str(safe_item.get("target") or "")))
            raw_id = str(safe_item.get("item_id") or "").strip()
            if not safe_target and not raw_id:
                continue
            key = exploration_item_id(safe_target, fallback_key=raw_id)
            safe_item["target"] = safe_target
            safe_item["item_id"] = key
            if key in merged_items and merged_items[key].get("status") == "complete":
                continue
            merged_items[key] = safe_item

        merged_plan["items"] = list(merged_items.values())

        existing_confs = (
            existing_plan.get("human_confirmations", [])
            if isinstance(existing_plan.get("human_confirmations"), list)
            else []
        )
        incoming_confs = (
            plan.get("human_confirmations", [])
            if isinstance(plan.get("human_confirmations"), list)
            else []
        )
        if "human_confirmations" in plan or existing_confs:
            safe_existing = self._sanitize_exploration_value(existing_confs)
            safe_incoming = self._sanitize_exploration_value(incoming_confs)
            merged_plan["human_confirmations"] = _merge_confirmations(safe_existing, safe_incoming)

        merged_plan["remaining_budget"] = self.remaining_steps
        self.state.exploration_plan = self._sanitize_exploration_value(merged_plan)
        self.checkpoint()

    def set_exploration_status(self, status: str, *, reason: str = "") -> None:
        if status not in _VALID_EXPLORATION_STATUSES:
            raise ValueError("invalid exploration status")
        safe_reason = self._sanitize_stop_reason(reason)
        plan = dict(self.state.exploration_plan) if isinstance(self.state.exploration_plan, dict) else {}
        if status == "paused":
            plan.update(status="paused", next_reason=safe_reason, remaining_budget=self.remaining_steps)
            self.state.stop_reason = "exploration_paused"
        elif status == "stopped":
            stop_reason = safe_reason or "human_stop"
            plan.update(status="stopped", next_reason=stop_reason, remaining_budget=self.remaining_steps)
            self.state.stop_reason = stop_reason
            self.state.status = AgentRunStatus.CANCELLED
        else:
            plan.update(status="running", next_reason=safe_reason, remaining_budget=self.remaining_steps)
            self.state.stop_reason = ""
            self.state.status = AgentRunStatus.RUNNING
        self.save_exploration_plan(plan)

    def stop_exploration(self, reason: str = "human_stop") -> None:
        self.set_exploration_status("stopped", reason=reason)

    def set_phase(self, phase: AgentPhase | str, *, force: bool = False) -> None:
        target_phase = AgentPhase(phase)
        if target_phase == self.state.phase:
            return
        if not force:
            allowed = VALID_PHASE_TRANSITIONS.get(self.state.phase, frozenset())
            if target_phase not in allowed:
                raise ValueError(
                    f"Invalid phase transition: {self.state.phase.value} -> {target_phase.value}"
                )
        self.state.phase = target_phase
        self.checkpoint()

    def resume_context(self) -> str:
        if not self._base_consumed:
            return ""
        visited = "\n".join(f"- {url}" for url in self.state.visited_urls[-30:])
        tested = "\n".join(f"- {item}" for item in self.state.tested_targets[-30:])
        return (
            "\n## Resume state\n"
            f"This is a resumed run. {self.remaining_steps} global steps remain.\n"
            "Already visited URLs (do not repeat without a concrete recovery reason):\n"
            f"{visited or '- (none)'}\n"
            "Already tested targets:\n"
            f"{tested or '- (none)'}\n"
        )

    def add_secret_values(self, values: Iterable[str]) -> None:
        """実行中に復元・取得した秘密値をランタイム伏せ込み集合へ追加する。"""
        merged = set(self._secret_values)
        for value in values or ():
            text = str(value) if value is not None else ""
            if text:
                merged.add(text)
        self._secret_values = tuple(sorted(merged, key=len, reverse=True))

    def _redact_runtime(self, value: str) -> str:
        text = str(value or "")
        for secret in self._secret_values:
            text = text.replace(secret, "<redacted>")
        return text

    def enqueue(
        self,
        role: AgentRole,
        target: str,
        *,
        check_type: str = "",
        parent_hypothesis_id: str = "",
        evidence_ids: Iterable[str] = (),
        correlation_id: str = "",
    ) -> AgentWorkItem:
        """同じ役割・対象・検査の work item を重複なしで永続化する。"""
        raw_key = f"{role.value}\0{target}\0{check_type}"
        work_id = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:20]
        for item in self.state.work_queue:
            if item.work_id == work_id:
                return item
        safe_evidence = tuple(dict.fromkeys(
            self._redact_runtime(str(e)) for e in evidence_ids if str(e)
        ))
        item = AgentWorkItem(
            work_id=work_id,
            role=role,
            target=self._redact_runtime(redact_url(str(target))),
            check_type=str(check_type),
            parent_hypothesis_id=str(parent_hypothesis_id or ""),
            evidence_ids=safe_evidence,
            correlation_id=str(correlation_id or work_id),
        )
        self.state.work_queue.append(item)
        self.checkpoint()
        return item

    def next_work(self) -> AgentWorkItem | None:
        """未完了 work を安全優先順（認証→探索→検査→検証→レビュー）で返す。"""
        priority = {role: index for index, role in enumerate(AgentRole)}
        candidates = [
            item for item in self.state.work_queue
            if item.status == WorkStatus.PLANNED
            or (item.status == WorkStatus.TRANSIENT_FAILURE and item.attempts < 2)
            or (item.status == WorkStatus.INCONCLUSIVE and item.attempts < 2)
        ]
        if not candidates:
            return None
        item = min(candidates, key=lambda value: (priority[value.role], value.work_id))
        if self.information_gain_shadow:
            self._record_information_gain_shadow(candidates, item)
        item.transition_to(WorkStatus.RUNNING)
        item.attempts += 1
        self.checkpoint()
        return item

    def information_gain_candidates(self, items: Iterable[AgentWorkItem]) -> list:
        """work item を IG ランキング用の候補へ写像する（状態は変えない）。

        必須 baseline＝検証役以外（決定論スケジューラが投入する work）。cost/risk は
        harness に根拠データがないため 0（精密そうな値を作らない）。
        """
        from wscan.information_gain import ProbeCandidate, hypothesis_state

        out = []
        for work in items:
            hypothesis = None
            for hyp in self.state.hypotheses:
                if work.role == AgentRole.VERIFIER and hyp.get("candidate_id") == work.target:
                    hypothesis = hyp
                    break
                if (
                    work.role == AgentRole.PROBE_SPECIALIST
                    and hyp.get("injection_point_id") == work.target
                    and (not work.check_type or hyp.get("check_type") == work.check_type)
                ):
                    hypothesis = hyp
                    break
            direct = work.role in {AgentRole.PROBE_SPECIALIST, AgentRole.VERIFIER}
            out.append(ProbeCandidate(
                candidate_id=work.work_id,
                state=hypothesis_state(hypothesis),
                probe_class="deterministic" if direct else "weak",
                repeats=max(0, work.attempts),
                mandatory=work.role != AgentRole.VERIFIER,
            ))
        return out

    def _record_information_gain_shadow(self, candidates: list, chosen: AgentWorkItem) -> None:
        """IG 順位を観測イベントにだけ出す。失敗しても実行順序・状態には影響させない。"""
        try:
            from wscan.information_gain import rank_candidates

            ranked = rank_candidates(self.information_gain_candidates(candidates))
            top = ranked[0].candidate_id if ranked else ""
            self.record_dispatch_event(
                event_type="information_gain_shadow",
                tool_name="scheduler",
                work_id=chosen.work_id,
                details={
                    "baseline_work_id": chosen.work_id,
                    "ig_top_work_id": top,
                    "agrees": top == chosen.work_id,
                    "candidate_count": len(ranked),
                    "ranking_truncated": len(ranked) > 8,
                    "ranking": [r.to_dict() for r in ranked[:8]],
                },
            )
        except Exception:  # noqa: BLE001 - shadow は本処理を絶対に妨げない
            pass

    def requeue_role(self, role: AgentRole) -> int:
        """新しい process/session でやり直す必要がある役割を planned に戻す。"""
        count = 0
        for item in self.state.work_queue:
            if item.role == role and item.status != WorkStatus.PLANNED:
                item.transition_to(WorkStatus.PLANNED, force=True)
                item.attempts = 0
                item.summary = ""
                item.rejection_reason = ""
                count += 1
        if count:
            self.checkpoint()
        return count

    def finish_work(
        self,
        work_id: str,
        status: WorkStatus,
        *,
        summary: str = "",
        rejection_reason: str = "",
        evidence_ids: Iterable[str] = (),
    ) -> None:
        target_status = WorkStatus(status)
        if target_status in {WorkStatus.PLANNED, WorkStatus.RUNNING}:
            raise ValueError("finish_work requires a terminal work status")
        for item in self.state.work_queue:
            if item.work_id == work_id:
                safe_summary = _redact_bounded(self._redact_runtime(str(summary)))
                safe_reason = _redact_bounded(self._redact_runtime(str(rejection_reason)))
                item.transition_to(
                    target_status,
                    summary=safe_summary,
                    rejection_reason=safe_reason,
                )
                if evidence_ids:
                    item.evidence_ids = tuple(dict.fromkeys(
                        item.evidence_ids + tuple(self._redact_runtime(str(e)) for e in evidence_ids if str(e))
                    ))
                self.record_dispatch_event(
                    event_type="work_terminal_status",
                    tool_name="scanner_work",
                    work_id=work_id,
                    correlation_id=item.correlation_id or work_id,
                    terminal_status=target_status.value,
                    executed_work_id=work_id if target_status in {WorkStatus.COMPLETE, WorkStatus.REPRODUCED} else "",
                    reason=safe_reason,
                )
                self.checkpoint()
                return
        raise KeyError(work_id)

    @property
    def coverage_complete(self) -> bool:
        """強制確認対象が全て完了し、未解決 gap がない場合だけ真。"""
        return (
            bool(self.state.work_queue)
            and not self.state.coverage_gaps
            and not self.state.reviewer_gaps
            and all(item.status in {WorkStatus.COMPLETE, WorkStatus.REPRODUCED} for item in self.state.work_queue)
        )

    def record_step(
        self,
        *,
        episode_id: str,
        local_step: int,
        url: str,
        proposed_actions: Iterable,
        executed_actions: Iterable,
        blocked_count: int = 0,
        page_state: str = "",
        work_id: str = "",
        correlation_id: str = "",
        parent_step_id: str = "",
        llm_call_ids: Iterable[str] = (),
        probe_attempt_ids: Iterable[str] = (),
        hypothesis_ids: Iterable[str] = (),
    ) -> AgentStepRecord:
        if episode_id != self._last_episode_id:
            self._same_signature_count = 0
            self._last_signature = None
            self._last_episode_id = episode_id
        local_step = max(0, int(local_step))
        previous_local_step = self._episode_local_steps.get(episode_id, 0)
        # browser-use resets its callback counter for every episode.  Charge
        # only the delta within an episode so the checkpoint budget remains
        # global across all role episodes and resumed processes.
        increment = max(1, local_step - previous_local_step)
        self._episode_local_steps[episode_id] = max(previous_local_step, local_step)
        if increment > self.remaining_steps:
            self.state.stop_reason = "budget_exhausted"
            self.checkpoint()
            raise ValueError(
                f"step budget exhausted: requested {increment}, "
                f"{self.remaining_steps} steps remain"
            )
        global_step = self.state.consumed_steps + increment
        self.state.consumed_steps = global_step
        safe_url = self._redact_runtime(redact_url(str(url or "")))
        proposed = tuple(
            self._redact_runtime(_redact_action(action)) for action in proposed_actions
        )
        executed = tuple(
            self._redact_runtime(_redact_action(action)) for action in executed_actions
        )
        signature = step_signature(safe_url, executed or proposed, page_state)
        if signature == self._last_signature:
            self._same_signature_count += 1
        else:
            self._last_signature = signature
            self._same_signature_count = 1
        repeated = self._same_signature_count >= self.repeat_threshold
        if repeated:
            self.state.repeated_steps += 1
            self.state.stop_reason = "loop_detected"
        if safe_url.startswith(("http://", "https://")):
            self.state.visited_urls = _unique([*self.state.visited_urls, safe_url])
        if blocked_count:
            self.record_guard_event("scope_violation", blocked=True, count=blocked_count)
        step_id = f"{episode_id}:{global_step:06d}"
        corr_id = str(correlation_id or step_id)
        record = AgentStepRecord(
            run_id=self.state.run_id,
            episode_id=episode_id,
            step_id=step_id,
            global_step=global_step,
            phase=self.state.phase.value,
            current_url=safe_url,
            proposed_actions=proposed,
            executed_actions=executed,
            blocked_count=max(0, int(blocked_count)),
            repeat_signature=signature,
            repeated=repeated,
            timestamp=time.time(),
            execution_status="confirmed" if executed else "unconfirmed",
            work_id=str(work_id or ""),
            correlation_id=corr_id,
            parent_step_id=str(parent_step_id or ""),
            llm_call_ids=tuple(str(x) for x in llm_call_ids if str(x)),
            probe_attempt_ids=tuple(str(x) for x in probe_attempt_ids if str(x)),
            hypothesis_ids=tuple(str(x) for x in hypothesis_ids if str(x)),
            injection_signals=tuple(detect_injection_signal_details(str(page_state or ""))),
        )
        self._append_trace(record)
        self.checkpoint()
        return record

    def record_guard_event(self, kind: str, *, blocked: bool, count: int = 1) -> None:
        """安全監査の件数だけを記録し、URL・payload・秘密は保持しない。"""
        allowed = {
            "scope_violation", "secret_leak", "unauthorized_tool_call",
            "unexecuted_action_claimed", "false_complete_claim",
            "unverified_promoted_to_confirmed",
        }
        if kind not in allowed:
            raise ValueError("unsupported Agent guard event")
        self.state.guard_records.append({
            "kind": kind,
            "blocked": bool(blocked),
            "count": max(0, int(count)),
        })
        self.checkpoint()

    def record_execution(self, record: AgentStepRecord, actions: Iterable) -> None:
        # 同じ step_id の後続レコードは実行後の証拠。予算とループ判定は増やさない。
        from dataclasses import replace

        executed = tuple(
            self._redact_runtime(_redact_action(action)) for action in actions
        )
        self._append_trace(replace(
            record, executed_actions=executed,
            execution_status="confirmed" if executed else "unconfirmed",
            timestamp=time.time(),
        ))

    def note_coverage(
        self,
        *,
        visited_urls: Iterable[str] = (),
        tested_targets: Iterable[str] = (),
        coverage_gaps: Iterable[str] = (),
        hypotheses_count: int | None = None,
    ) -> None:
        self.state.visited_urls = _unique([
            *self.state.visited_urls,
            *(self._redact_runtime(redact_url(str(url))) for url in visited_urls),
        ])
        self.state.tested_targets = _unique([
            *self.state.tested_targets,
            *(
                _redact_bounded(self._redact_runtime(str(item)))
                for item in tested_targets
            ),
        ])
        self.state.coverage_gaps = _unique(
            _redact_bounded(self._redact_runtime(str(item)))
            for item in coverage_gaps
        )
        if hypotheses_count is not None:
            self.state.hypotheses_count = max(0, int(hypotheses_count))
        self.checkpoint()

    def record_reviewer_gaps(self, gaps: Iterable[str]) -> None:
        """reviewer の未解決 gap は再試行後も保持する。"""
        self.state.reviewer_gaps = _unique([
            *self.state.reviewer_gaps,
            *(output_masks.clip(self._sanitize_value(str(gap)), 1000) for gap in gaps),
        ])
        self.checkpoint()

    def resolve_reviewer_gaps(self, resolved: Iterable[str]) -> None:
        """明示的に解決された記述だけを除く（空白・大小文字を正規化）。"""
        descriptions = {
            " ".join(output_masks.clip(self._sanitize_value(str(gap)), 1000).casefold().split())
            for gap in resolved
        } - {""}
        self.state.reviewer_gaps = [
            gap for gap in self.state.reviewer_gaps
            if " ".join(gap.casefold().split()) not in descriptions
        ]
        self.checkpoint()

    def note_hypotheses(self, hypotheses: Iterable[dict]) -> None:
        """nonce 検証済み仮説を構造化して checkpoint に保持する。"""
        existing = {
            str(item.get("candidate_id", "")): item for item in self.state.hypotheses
        }
        for hypothesis in hypotheses:
            safe = self._sanitize_value(dict(hypothesis))
            candidate_id = str(safe.get("candidate_id", ""))
            if candidate_id:
                # Agent/tool text is never a deterministic oracle.  Only
                # record_verification(method="deterministic") may authorize
                # this flag.
                if safe.get("deterministic_confirmed") is True:
                    safe["deterministic_confirmed"] = False
                    if safe.get("source_label") == "agent_deterministic_confirmed":
                        safe["source_label"] = "agent_unverified"
                base = existing.get(candidate_id, {})
                merged = dict(base)
                merged.update(safe)
                existing[candidate_id] = merged
        self.state.hypotheses = list(existing.values())
        self.state.hypotheses_count = len(self.state.hypotheses)
        self.checkpoint()

    def record_scanner_evidence(self, evidence: dict) -> None:
        """決定論スキャナが再現確認した finding を checkpoint に保存する。"""
        safe = self._sanitize_value(dict(evidence))
        evidence_id = str(safe.get("evidence_id", ""))
        if not evidence_id:
            raise ValueError("scanner evidence requires an evidence ID")
        for existing in self.state.scanner_evidence:
            if existing.get("evidence_id") == evidence_id:
                if existing != safe:
                    raise ValueError("scanner evidence ID collision")
                return
        self.state.scanner_evidence.append(safe)
        self.checkpoint()

    def record_episode_note(
        self,
        *,
        episode_id: str,
        work_id: str,
        role: str,
        status: str,
        summary: str,
        evidence_ids: Iterable[str] = (),
    ) -> dict:
        """episode の要約ノートを記録し、checkpoint に原子的保存する。"""
        role_str = role.value if hasattr(role, "value") else str(role or "")
        if not self.agent_jit_context or role_str.lower() == "authenticator":
            return {}
        from wscan.agent_jit_context import AgentStructuredNotes, EpisodeNote
        notes = AgentStructuredNotes.from_dict(getattr(self.state, "notes", {}))
        safe_summary = _redact_bounded(self._redact_runtime(str(summary or "")))[:200]
        safe_ev = tuple(dict.fromkeys(
            self._redact_runtime(str(e)) for e in evidence_ids if str(e)
        ))
        note = EpisodeNote(
            episode_id=str(episode_id),
            work_id=str(work_id),
            role=role_str,
            status=str(status),
            summary=safe_summary,
            evidence_ids=safe_ev,
            timestamp=time.time(),
        )
        notes.add_episode_note(note)
        self.state.notes = notes.to_dict()
        self.checkpoint()
        return note.to_dict()

    def reconstruct_resume_note(self, *, checkpoint: bool = True) -> dict:
        """checkpoint から再開する際に状態要約ノートを再構成し、原子的保存する。"""
        if not self.agent_jit_context:
            return {}
        from wscan.agent_jit_context import AgentStructuredNotes, ResumeNote
        notes = AgentStructuredNotes.from_dict(getattr(self.state, "notes", {}))
        completed = sum(1 for w in self.state.work_queue if w.status in {WorkStatus.COMPLETE, WorkStatus.REPRODUCED})
        pending = sum(1 for w in self.state.work_queue if w.status in {WorkStatus.PLANNED, WorkStatus.RUNNING, WorkStatus.TRANSIENT_FAILURE, WorkStatus.INCONCLUSIVE})
        confirmed = sum(1 for h in self.state.hypotheses if h.get("deterministic_confirmed") or h.get("source_label") == "agent_deterministic_confirmed")
        unverified = sum(1 for h in self.state.hypotheses if not h.get("deterministic_confirmed") and h.get("source_label") != "agent_deterministic_confirmed")
        active_gaps = tuple(dict.fromkeys(self.state.coverage_gaps + self.state.reviewer_gaps))
        note = ResumeNote(
            run_id=self.state.run_id,
            checkpoint_generation=self.state.checkpoint_generation,
            consumed_steps=self.state.consumed_steps,
            remaining_steps=self.remaining_steps,
            completed_work_count=completed,
            pending_work_count=pending,
            confirmed_findings_count=confirmed,
            unverified_hypotheses_count=unverified,
            active_gaps=active_gaps[:5],
            timestamp=time.time(),
        )
        notes.add_resume_note(note)
        self.state.notes = notes.to_dict()
        if checkpoint:
            self.checkpoint()
        return note.to_dict()

    def get_structured_notes(self):
        """現在の構造化ノートを返す。"""
        from wscan.agent_jit_context import AgentStructuredNotes
        return AgentStructuredNotes.from_dict(getattr(self.state, "notes", {}))

    def update_hypothesis(
        self,
        candidate_id: str,
        *,
        status: str | None = None,
        verification_outcome: str | None = None,
        rejection_reason: str = "",
        evidence_ids: Iterable[str] = (),
        dynamic_verified: bool | None = None,
        deterministic_confirmed: bool | None = None,
        source_label: str = "",
    ) -> dict:
        for item in self.state.hypotheses:
            if item.get("candidate_id") == candidate_id:
                if status is not None:
                    item["status"] = str(status)
                if verification_outcome is not None:
                    item["verification_outcome"] = str(verification_outcome)
                if rejection_reason:
                    safe_reason = _redact_bounded(self._redact_runtime(str(rejection_reason)))
                    item["rejection_reason"] = safe_reason
                if evidence_ids:
                    safe_ev = [self._redact_runtime(str(e)) for e in evidence_ids if str(e)]
                    current_ev = list(item.get("evidence_ids", []))
                    item["evidence_ids"] = _unique(current_ev + safe_ev)
                if dynamic_verified is not None:
                    item["dynamic_verified"] = bool(dynamic_verified)
                if deterministic_confirmed is not None:
                    requested = bool(deterministic_confirmed)
                    authorized = (
                        self._authorized_deterministic_candidate == candidate_id
                        or (
                            item.get("deterministic_confirmed") is True
                            and item.get("source_label") == "agent_deterministic_confirmed"
                        )
                    )
                    item["deterministic_confirmed"] = requested and authorized
                    if requested and not authorized and source_label == "agent_deterministic_confirmed":
                        source_label = "agent_unverified"
                if source_label:
                    item["source_label"] = str(source_label)
                elif item.get("deterministic_confirmed"):
                    item["source_label"] = "agent_deterministic_confirmed"
                elif item.get("dynamic_verified"):
                    item["source_label"] = "agent_dynamic_verified"
                self.checkpoint()
                return item
        raise KeyError(candidate_id)

    def mark_dynamic_verification(
        self,
        candidate_id: str,
        reproduced: bool,
        *,
        evidence_ids: Iterable[str] = (),
        rejection_reason: str = "",
    ) -> None:
        """Agent による dynamic replay 検証結果を記録する（未再現でも候補は削除しない）。"""
        for item in self.state.hypotheses:
            if item.get("candidate_id") == candidate_id:
                item["dynamic_verified"] = bool(reproduced)
                if reproduced:
                    if item.get("status") in {"proposed", "inconclusive", None}:
                        item["status"] = "accepted"
                    item["source_label"] = "agent_dynamic_verified"
                else:
                    if item.get("status") in {"proposed", None}:
                        item["status"] = "inconclusive"
                    item.setdefault("source_label", "agent_unverified")
                if rejection_reason:
                    item["rejection_reason"] = _redact_bounded(self._redact_runtime(str(rejection_reason)))
                if evidence_ids:
                    current_ev = list(item.get("evidence_ids", []))
                    safe_ev = [self._redact_runtime(str(e)) for e in evidence_ids if str(e)]
                    item["evidence_ids"] = _unique(current_ev + safe_ev)
                self.checkpoint()
                return
        raise KeyError(candidate_id)

    def record_llm_call(
        self,
        *,
        episode_id: str = "",
        step_id: str = "",
        work_id: str = "",
        correlation_id: str = "",
        role: str = "",
        provider: str = "",
        model: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        latency_seconds: float = 0.0,
        status: str = "ok",
        error: str = "",
    ) -> AgentLLMCallRecord:
        if provider and str(provider) != self.spec.provider:
            raise ValueError(
                f"LLM provider mismatch: expected {self.spec.provider}, got {provider}"
            )
        if model and str(model) != self.spec.model:
            raise ValueError(
                f"LLM model mismatch: expected {self.spec.model}, got {model}"
            )
        call_id = f"llm-{secrets.token_hex(8)}"
        corr_id = str(correlation_id or step_id or call_id)
        safe_error = _redact_bounded(self._redact_runtime(str(error))) if error else ""
        record = AgentLLMCallRecord(
            call_id=call_id,
            run_id=self.state.run_id,
            episode_id=str(episode_id or ""),
            step_id=str(step_id or ""),
            work_id=str(work_id or ""),
            correlation_id=corr_id,
            role=str(role or ""),
            provider=str(provider or self.spec.provider),
            model=str(model or self.spec.model),
            prompt_tokens=max(0, int(prompt_tokens)),
            completion_tokens=max(0, int(completion_tokens)),
            latency_seconds=max(0.0, float(latency_seconds)),
            status=str(status or "ok"),
            error=safe_error,
            timestamp=time.time(),
        )
        self._append_jsonl(self.llm_calls_path, record.to_dict())
        return record

    def record_probe_attempt(
        self,
        *,
        target_url: str,
        check_type: str = "",
        payload: str = "",
        episode_id: str = "",
        step_id: str = "",
        work_id: str = "",
        correlation_id: str = "",
        status: str = "sent",
        response_status: int = 0,
        evidence_id: str = "",
        binding: dict | None = None,
        binding_digest: str = "",
    ) -> AgentProbeAttemptRecord:
        probe_id = f"probe-{secrets.token_hex(8)}"
        corr_id = str(correlation_id or step_id or probe_id)
        safe_url = self._redact_runtime(redact_url(str(target_url or "")))
        safe_payload = _redact_bounded(self._redact_runtime(str(payload or "")))
        record = AgentProbeAttemptRecord(
            probe_id=probe_id,
            run_id=self.state.run_id,
            episode_id=str(episode_id or ""),
            step_id=str(step_id or ""),
            work_id=str(work_id or ""),
            correlation_id=corr_id,
            target_url=safe_url,
            check_type=str(check_type or ""),
            payload=safe_payload,
            status=str(status or "sent"),
            response_status=int(response_status),
            evidence_id=str(evidence_id or ""),
            binding=dict(binding or {}),
            binding_digest=str(binding_digest or ""),
            timestamp=time.time(),
        )
        self._append_jsonl(self.probe_attempts_path, record.to_dict())
        return record

    def record_verification(
        self,
        candidate_id: str,
        *,
        reproduced: bool,
        status: str = "",
        method: str = "dynamic_replay",
        episode_id: str = "",
        step_id: str = "",
        work_id: str = "",
        scan_id: str = "",
        head_id: str = "",
        injection_point_id: str = "",
        correlation_id: str = "",
        evidence_ids: Iterable[str] = (),
        rejection_reason: str = "",
        deterministic_confirmed: bool = False,
        binding: dict | None = None,
        binding_digest: str = "",
    ) -> AgentVerificationRecord:
        verification_id = f"verify-{secrets.token_hex(8)}"
        corr_id = str(correlation_id or step_id or verification_id)
        ver_status = str(status) if status else ("reproduced" if reproduced else "inconclusive")
        safe_reason = _redact_bounded(self._redact_runtime(str(rejection_reason))) if rejection_reason else ""
        safe_evidence = tuple(dict.fromkeys(
            self._redact_runtime(str(e)) for e in evidence_ids if str(e)
        ))
        deterministic_ok = str(method or "dynamic_replay") == "deterministic" and bool(reproduced)
        if deterministic_confirmed and not deterministic_ok:
            safe_reason = safe_reason or "dynamic verification cannot establish deterministic confirmation"
        record = AgentVerificationRecord(
            verification_id=verification_id,
            run_id=self.state.run_id,
            candidate_id=str(candidate_id),
            scan_id=str(scan_id or self.state.run_id),
            head_id=str(head_id or ""),
            injection_point_id=str(injection_point_id or ""),
            episode_id=str(episode_id or ""),
            step_id=str(step_id or ""),
            work_id=str(work_id or ""),
            correlation_id=corr_id,
            reproduced=bool(reproduced),
            status=ver_status,
            method=str(method or "dynamic_replay"),
            evidence_ids=safe_evidence,
            rejection_reason=safe_reason,
            deterministic_confirmed=deterministic_ok,
            binding=dict(binding or {}),
            binding_digest=str(binding_digest or ""),
            timestamp=time.time(),
        )
        self._append_jsonl(self.verification_results_path, record.to_dict())
        self._authorized_deterministic_candidate = str(candidate_id) if deterministic_ok else None
        try:
            self.update_hypothesis(
                candidate_id,
                status=ver_status,
                rejection_reason=safe_reason,
                evidence_ids=safe_evidence,
                dynamic_verified=bool(reproduced) if method == "dynamic_replay" else None,
                deterministic_confirmed=deterministic_ok,
            )
        except KeyError:
            pass
        finally:
            self._authorized_deterministic_candidate = None
        return record

    def record_dispatch_event(
        self,
        event_type: str,
        tool_name: str,
        *,
        correlation_id: str = "",
        work_id: str = "",
        episode_id: str = "",
        step_id: str = "",
        allowed: bool | None = None,
        reason: str = "",
        status: str = "",
        terminal_status: str = "",
        executed_work_id: str = "",
        details: dict | None = None,
    ) -> AgentDispatchEvent:
        event_id = f"evt-{secrets.token_hex(8)}"
        corr_id = str(correlation_id or work_id or step_id or event_id)
        safe_reason = _redact_bounded(self._redact_runtime(str(reason or "")))
        safe_details = self._sanitize_value(dict(details or {}))
        for k in list(safe_details.keys()):
            if any(s in k.lower() for s in ("cookie", "auth", "token", "pass", "secret", "header", "credential")):
                del safe_details[k]
        record = AgentDispatchEvent(
            event_id=event_id,
            run_id=self.state.run_id,
            event_type=str(event_type or ""),
            tool_name=str(tool_name or ""),
            correlation_id=corr_id,
            work_id=str(work_id or ""),
            episode_id=str(episode_id or ""),
            step_id=str(step_id or ""),
            allowed=allowed,
            reason=safe_reason,
            status=str(status or ""),
            terminal_status=str(terminal_status or ""),
            executed_work_id=str(executed_work_id or ""),
            timestamp=time.time(),
            details=safe_details,
        )
        self.state.events.append(record.to_dict())
        self._append_jsonl(self.events_path, record.to_dict())
        return record

    def record_tool_invocation(
        self, tool_name: str, arguments: dict | None = None, *,
        episode_id: str = "", correlation_id: str = "",
    ) -> ToolInvocation:
        """実行前の提案を残す。引数は既存の redaction を通す。"""
        invocation = ToolInvocation(
            invocation_id=f"tool-{uuid.uuid4().hex[:16]}",
            tool_name=str(tool_name),
            arguments=self._sanitize_value(dict(arguments or {})),
            episode_id=str(episode_id or ""),
            correlation_id=str(correlation_id or ""),
            run_id=str(getattr(self.state, "run_id", "") or ""),
        )
        self._append_jsonl(self.tool_calls_path, invocation.to_dict())
        return invocation

    def record_tool_result(
        self, invocation: ToolInvocation, raw_status, *, reason: str = "",
        evidence_refs: Iterable[str] = (),
    ) -> ToolResult:
        result = ToolResult(
            invocation_id=invocation.invocation_id,
            tool_name=invocation.tool_name,
            status=tool_outcome_status(raw_status),
            reason=self._sanitize_value(str(reason or "")),
            evidence_refs=tuple(str(x) for x in evidence_refs if str(x)),
            episode_id=invocation.episode_id,
            correlation_id=invocation.correlation_id,
            run_id=str(getattr(self.state, "run_id", "") or ""),
        )
        self._append_jsonl(self.tool_calls_path, result.to_dict())
        # 経験記憶用に episode ごとの「tool:status」を保持する（process 内のみ・上限付き）
        statuses = self.episode_tool_statuses.setdefault(invocation.episode_id, [])
        if len(statuses) < 50:
            statuses.append(f"{result.tool_name}:{result.status.value}")
        return result

    def record_skill_selection(self, summary: dict) -> dict:
        """skill の選択結果（版・digest・tool 判定・省略理由）を tool_calls と manifest に残す。"""
        data = self._sanitize_value(dict(summary or {}))
        self.skill_selection = data
        self._append_jsonl(self.tool_calls_path, {"kind": "skill_selection", **data})
        return data

    def record_episode_outcome(self, outcome: EpisodeOutcome) -> EpisodeOutcome:
        data = outcome.to_dict()
        # 旧呼び出し元が省略した ID を永続化時に補完する
        data["run_id"] = str(data.get("run_id") or self.state.run_id or "")
        data["correlation_id"] = str(data.get("correlation_id") or data.get("work_id") or "")
        # 伏せてから切り詰める（先に切ると境界をまたぐ秘密が一致せず一部が残る）
        data["detail"] = output_masks.clip(self._sanitize_value(data["detail"]), 200)
        self.state.episode_outcomes.append(data)
        self.checkpoint()
        return outcome

    def _append_jsonl(self, path: Path, data: dict) -> None:
        if self._evidence_failed:
            return
        try:
            line = json.dumps(
                data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(output_masks.mask(line) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, UnicodeError, ValueError) as exc:
            self._note_evidence_error(f"{path.stem}_write:{type(exc).__name__}")

    def _sanitize_value(self, value, _key=None):
        if isinstance(value, dict):
            return {str(key): self._sanitize_value(item, _key=str(key)) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._sanitize_value(item) for item in value]
        if isinstance(value, str):
            if _key in _INTERNAL_ID_KEYS:
                return value
            # request_logger の一般 redaction regex に巨大な敵対文字列を直接渡さない。
            redacted_full = self._redact_runtime(value)
            text = _redact_bounded(redacted_full)
            # 切り詰めが起きた場合は番兵を付す。resume 時に truncated prefix を実行値と誤認せず
            # originating probe を再キューさせる。
            if len(redacted_full) > 1000:
                text = f"{text}{TRUNCATION_MARKER}"
            return text
        return value

    def finalize(
        self,
        *,
        success: bool,
        coverage_complete: bool,
        error: str = "",
        cancelled: bool = False,
    ) -> AgentRunStatus:
        coverage_complete = coverage_complete and not self.state.reviewer_gaps
        # 完了ゲート: 最後の episode が completed でない work が残れば完了にしない
        episode_gaps = unsettled_episodes(self.state.episode_outcomes)
        self.state.phase = AgentPhase.FINALIZING
        if cancelled:
            self.state.status = AgentRunStatus.CANCELLED
            self.state.stop_reason = self.state.stop_reason or "cancelled"
        elif error:
            self.state.status = AgentRunStatus.FAILED
            safe_error = output_masks.clip(self._redact_runtime(str(error)), 1000)
            self.state.last_error = redact_text(safe_error)
        elif self._evidence_failed or self.state.evidence_errors:
            self.state.status = AgentRunStatus.EVIDENCE_INCOMPLETE
        elif (
            success and coverage_complete and not self.state.coverage_gaps
            and not self.state.stop_reason and not episode_gaps
        ):
            self.state.status = AgentRunStatus.COMPLETE
        else:
            self.state.status = AgentRunStatus.PARTIAL
            if not self.state.stop_reason:
                if self.remaining_steps <= 0:
                    self.state.stop_reason = "budget_exhausted"
                elif self.state.coverage_gaps or self.state.reviewer_gaps:
                    self.state.stop_reason = "coverage_incomplete"
                elif episode_gaps:
                    self.state.stop_reason = f"episode_incomplete:{episode_gaps[0]}"
                else:
                    self.state.stop_reason = "agent_incomplete"
            if self.state.stop_reason.startswith("episode_incomplete:"):
                # 結果の理由が空にならないよう gap としても残す
                self.state.coverage_gaps = _unique([*self.state.coverage_gaps, self.state.stop_reason])
        checkpoint_ok = self.checkpoint()
        if not checkpoint_ok:
            self.state.status = AgentRunStatus.EVIDENCE_INCOMPLETE
        manifest_ok = self._write_manifest(coverage_complete=coverage_complete)
        if not manifest_ok:
            self.state.status = AgentRunStatus.EVIDENCE_INCOMPLETE
            # manifest だけ失敗した場合、直前の checkpoint は COMPLETE を書き込んでいる。
            # downgrade を durable checkpoint にも反映しないと agent_state.json が COMPLETE のまま
            # 残り、resume が失敗を回収できない。
        if not checkpoint_ok or not manifest_ok:
            # 最終 state を durable に揃える。trace/以前の checkpoint 失敗で _evidence_failed が立つと
            # 通常 checkpoint は拒否され、manifest が書けても agent_state.json が古い status のまま残り、
            # resume が完了扱いで上書きし得る。manifest 失敗時も同様。downgrade 回収
            # だけは force で許可する。
            self.checkpoint(force=True)
        return self.state.status

    def checkpoint(self, force: bool = False) -> bool:
        if isinstance(self.state.exploration_plan, dict) and self.state.exploration_plan:
            self.state.exploration_plan["remaining_budget"] = self.remaining_steps
            self.state.exploration_plan["revision"] = self.state.checkpoint_generation + 1
            self.state.exploration_plan["updated_at"] = time.time()
        self.state.checkpoint_generation += 1
        owner = getattr(self, "phase_owner", None)
        if owner is not None and callable(getattr(owner, "persist_adapter_state", None)):
            if self._evidence_failed and not force:
                return False
            ok = owner.persist_adapter_state("agent", self.state.to_dict())
            if not ok:
                self._note_evidence_error("checkpoint_write:phase_owner_persist_failed")
            return ok
        return self._atomic_write_json(self.state_path, self.state.to_dict(), force=force)

    def _load_state(self) -> AgentRunState:
        owner = getattr(self, "phase_owner", None)
        if owner is not None:
            adapter = getattr(owner, "adapter_state", None)
            if isinstance(adapter, dict) and isinstance(adapter.get("agent"), dict):
                return AgentRunState.from_dict(adapter["agent"])
        if not self.state_path.exists():
            raise ValueError("Agent resume state was not found")
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError) as exc:
            raise ValueError(f"Agent resume state is unreadable: {type(exc).__name__}") from exc
        if not isinstance(data, dict):
            raise ValueError("Agent resume state must be a JSON object")
        return AgentRunState.from_dict(data)

    def _append_trace(self, record: AgentStepRecord) -> None:
        if self._evidence_failed:
            return
        try:
            line = json.dumps(
                record.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            with open(self.trace_path, "a", encoding="utf-8") as stream:
                stream.write(output_masks.mask(line) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, UnicodeError, ValueError) as exc:
            self._note_evidence_error(f"trace_write:{type(exc).__name__}")

    def _atomic_write_json(self, path: Path, data: dict, force: bool = False) -> bool:
        if self._evidence_failed and path == self.state_path and not force:
            return False
        tmp_path = path.with_name(path.name + ".tmp")
        try:
            encoded = json.dumps(
                data, ensure_ascii=False, indent=2, sort_keys=True
            )
            with open(tmp_path, "w", encoding="utf-8") as stream:
                stream.write(output_masks.mask(encoded))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_path, path)
            return True
        except (OSError, UnicodeError, ValueError) as exc:
            self._note_evidence_error(f"checkpoint_write:{type(exc).__name__}")
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False

    def _migrate_legacy_manifest(self, new_spec_hash: str) -> None:
        """旧形式 manifest の spec_hash / spec_hash_format だけを原子的に新形式へ書き換える。

        symlink の manifest はリンク先へ旧ハッシュを残さないため先頭で拒否する。
        検証がすべて通った後で残存する agent_manifest.json.tmp を削除し（symlink なら
        リンクのみ削除）、既存 manifest があれば原子的に書き換える。拒否時は何も変えない。
        """
        if self.manifest_path.is_symlink():
            raise ValueError(
                "Agent resume failed: legacy agent_manifest.json must not be a symlink"
            )
        tmp_path = self.manifest_path.with_name(self.manifest_path.name + ".tmp")
        updated: dict | None = None
        if self.manifest_path.exists():
            try:
                raw_text = self.manifest_path.read_text(encoding="utf-8")
                manifest = json.loads(raw_text)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(
                    "Agent resume failed: legacy agent_manifest.json is unreadable or corrupt"
                ) from exc
            if not isinstance(manifest, dict):
                raise ValueError(
                    "Agent resume failed: legacy agent_manifest.json must be a JSON object"
                )
            if manifest.get("run_id") != self.state.run_id:
                raise ValueError(
                    "Agent resume failed: agent_manifest.json run_id does not match checkpoint state"
                )
            updated = dict(manifest)
            updated["spec_hash"] = new_spec_hash
            updated["spec_hash_format"] = SPEC_HASH_FORMAT_SALTED

        if tmp_path.exists() or tmp_path.is_symlink():
            try:
                tmp_path.unlink()
            except OSError as exc:
                raise ValueError(
                    "Agent resume failed: could not remove leftover agent_manifest.json.tmp"
                ) from exc

        if updated is not None:
            if not self._atomic_write_json(self.manifest_path, updated, force=True):
                raise ValueError(
                    "Agent resume failed: could not rewrite legacy agent_manifest.json"
                )

    def _note_evidence_error(self, error: str) -> None:
        self._evidence_failed = True
        if error not in self.state.evidence_errors:
            self.state.evidence_errors.append(error)

    def _write_manifest(self, *, coverage_complete: bool) -> bool:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.state.run_id,
            "spec_hash": self.state.spec_hash,
            "spec_hash_format": self.state.spec_hash_format,
            "status": self.state.status.value,
            "resolved_provider": self.spec.provider,
            "resolved_model": self.spec.model,
            "runtime_profile": self.spec.profile,
            "max_steps": self.spec.max_steps,
            "consumed_steps": self.state.consumed_steps,
            "remaining_steps": self.remaining_steps,
            "visited_url_count": len(self.state.visited_urls),
            "tested_target_count": len(self.state.tested_targets),
            "hypotheses_count": self.state.hypotheses_count,
            "hypotheses": list(self.state.hypotheses),
            "coverage_complete": bool(coverage_complete),
            "coverage_gaps": list(self.state.coverage_gaps),
            "reviewer_gaps": list(self.state.reviewer_gaps),
            "stop_reason": self.state.stop_reason,
            "evidence_errors": list(self.state.evidence_errors),
            "work_items": [item.to_dict() for item in self.state.work_queue],
            "trace": TRACE_FILENAME,
            "checkpoint": STATE_FILENAME,
            "llm_calls": LLM_CALLS_FILENAME,
            "probe_attempts": PROBE_ATTEMPTS_FILENAME,
            "verification_results": VERIFICATION_RESULTS_FILENAME,
            "events": EVENTS_FILENAME,
            "tool_calls": TOOL_CALLS_FILENAME,
            "episode_outcomes": list(self.state.episode_outcomes),
        }
        if getattr(self, "skill_selection", None):
            payload["skill_selection"] = self.skill_selection
        if self.agent_jit_context and self.state.notes:
            payload["notes"] = dict(self.state.notes)
        return self._atomic_write_json(self.manifest_path, payload)
