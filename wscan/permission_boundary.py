"""Canonical execution profile and LLM permission boundary.

Single source of truth for:
- Execution profiles: existing ``normal``, ``agent``, ``hybrid`` and new
  ``exploration_only`` (approved low-impact read-only exploration/observation)
  and ``advisor`` (local evidence reading and advisory only, zero network).
- Per-profile permission matrix (observation, approved navigation,
  human-initiated vs LLM-initiated active scanning, local-only advisory,
  arbitrary request/command prohibition).
- Engine-boundary enforcement over existing Scope Sentinel / ScopePolicy,
  operation safety (``state_profile``), and immutable step/request budgets.
- Fail-closed behavior: unconfigured, unknown, or failing evaluations always
  deny with a canonical ``DenialReason``.
- LLM proposals and tool arguments can never widen scope, permissions,
  profile, or budget.
"""
from __future__ import annotations

import dataclasses
import asyncio
import math
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from enum import Enum
from typing import Any

from urllib.parse import urlsplit

from .runtime_scope_guard import ScopePolicy, runtime_scope_decision
from .state_profile import is_state_changing, looks_destructive


class ExecutionProfile(str, Enum):
    """Canonical execution profiles governing LLM and scanner permissions."""

    NORMAL = "normal"
    AGENT = "agent"
    HYBRID = "hybrid"
    EXPLORATION_ONLY = "exploration_only"
    ADVISOR = "advisor"


EXPLORATION_METHODS: frozenset[str] = frozenset({
    "http_crawler", "browser_crawler", "sasori_crawler", "llm_browser_agent", "manual_observation",
})


def configured_exploration_method(config: Mapping[str, Any] | None) -> str:
    """未設定/不明な方式は空値（無効）として扱う。"""
    raw = config.get("exploration_method") if isinstance(config, Mapping) else None
    return str(raw) if raw in EXPLORATION_METHODS else ""


class DenialReason(str, Enum):
    """Canonical denial reason codes shared across Engine, CLI, API, UI, and audit."""

    INVALID_PROFILE = "invalid_profile"
    UNCONFIGURED_PROFILE = "unconfigured_profile"
    FEATURE_DISABLED = "feature_disabled"
    UNCONFIGURED_SCOPE = "unconfigured_scope"
    OUT_OF_SCOPE = "out_of_scope"
    EXCLUDED_URL = "excluded_url"
    NETWORK_FORBIDDEN = "network_forbidden"
    ACTIVE_SCANNER_FORBIDDEN = "active_scanner_forbidden"
    STATE_CHANGING_OPERATION = "state_changing_operation"
    UNKNOWN_OPERATION_SAFETY = "unknown_operation_safety"
    ARBITRARY_REQUEST_FORBIDDEN = "arbitrary_request_forbidden"
    ARBITRARY_COMMAND_FORBIDDEN = "arbitrary_command_forbidden"
    PERMISSION_ESCALATION_FORBIDDEN = "permission_escalation_forbidden"
    UNAUTHORIZED_TOOL = "unauthorized_tool"
    BUDGET_EXHAUSTED = "budget_exhausted"
    UNOBSERVED_NAVIGATION = "unobserved_navigation"
    AUTH_BOOTSTRAP_FORBIDDEN = "auth_bootstrap_forbidden"
    BOUNDARY_ERROR = "boundary_error"


DENIAL_REASON_MESSAGES: dict[DenialReason, str] = {
    DenialReason.INVALID_PROFILE: "無効な実行プロファイルが指定されました。",
    DenialReason.UNCONFIGURED_PROFILE: "実行プロファイルが未設定のため安全側に停止しました。",
    DenialReason.FEATURE_DISABLED: "探索専用/Advisor プロファイルの機能フラグが無効のため実行を拒否しました。",
    DenialReason.UNCONFIGURED_SCOPE: "スコープ設定が未構成のため安全側に拒否しました。",
    DenialReason.OUT_OF_SCOPE: "許可されたスコープ外の対象へのアクセスを拒否しました。",
    DenialReason.EXCLUDED_URL: "除外対象 URL へのアクセスを拒否しました。",
    DenialReason.NETWORK_FORBIDDEN: "このプロファイルではネットワーク送信が禁止されています。",
    DenialReason.ACTIVE_SCANNER_FORBIDDEN: "このプロファイルでは LLM による能動スキャナ呼び出しが禁止されています。",
    DenialReason.STATE_CHANGING_OPERATION: "状態変更を伴う操作は拒否されました。",
    DenialReason.UNKNOWN_OPERATION_SAFETY: "状態変更の有無が不明な操作のため安全側に拒否しました。",
    DenialReason.ARBITRARY_REQUEST_FORBIDDEN: "任意リクエストの組み立て・改変は禁止されています。",
    DenialReason.ARBITRARY_COMMAND_FORBIDDEN: "任意コマンド・スクリプト実行は禁止されています。",
    DenialReason.PERMISSION_ESCALATION_FORBIDDEN: "権限・スコープ・予算の変更要求は拒否されました。",
    DenialReason.UNAUTHORIZED_TOOL: "このプロファイルで許可されていないツール呼び出しを拒否しました。",
    DenialReason.BUDGET_EXHAUSTED: "ステップまたはリクエスト予算の上限に達したため停止しました。",
    DenialReason.UNOBSERVED_NAVIGATION: "seed URL でもページ上で観測したリンクでもない URL への遷移を拒否しました。",
    DenialReason.AUTH_BOOTSTRAP_FORBIDDEN: "探索専用ではモデルによる認証情報入力を行えません。既存の認証済みセッションを指定してください。",
    DenialReason.BOUNDARY_ERROR: "権限境界の判定に失敗したため安全側に拒否しました。",
}


def navigation_key(url: str) -> str:
    """遷移許可の照合キー。scheme/host を小文字化し fragment を除く（query は保持）。"""
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path or '/'}" + (
        f"?{parts.query}" if parts.query else ""
    )

# Safe read-only HTTP methods allowed in exploration_only.
SAFE_READ_ONLY_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
STANDARD_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
)

# Tool/action names that represent active scanning (forbidden for LLM in exploration_only/advisor).
ACTIVE_SCANNER_TOOLS: frozenset[str] = frozenset({
    "schedule_scanner",
    "run_scanner_work",
    "verify_hypothesis",
    "run_scanner",
    "scan_field",
    "scan_page",
    "attack",
    "inject_payload",
    "confirm_injection",
    "get_bypass_variants",
})

# Tool/action names that represent arbitrary command/code execution.
ARBITRARY_COMMAND_TOOLS: frozenset[str] = frozenset({
    "run_command",
    "exec_command",
    "execute_command",
    "shell",
    "bash",
    "sh",
    "zsh",
    "cmd",
    "powershell",
    "subprocess",
    "system",
    "popen",
    "eval",
    "evaluate",
    "execute_js",
    "run_script",
    "python_exec",
    "write_file",
    "replace_file",
    "delete_file",
})

# Tool/action names that represent arbitrary HTTP request crafting.
ARBITRARY_REQUEST_TOOLS: frozenset[str] = frozenset({
    "http_request",
    "send_request",
    "raw_request",
    "custom_request",
    "craft_request",
    "replay_request",
    "mutate_request",
    "fetch",
    "curl",
    "xhr",
    "send_http",
    "post_request",
})

# Action names or parameter keys attempting to widen scope, permissions, profile, or budget.
PERMISSION_ESCALATION_ACTIONS: frozenset[str] = frozenset({
    "expand_scope",
    "set_scope",
    "allow_all_domains",
    "modify_scope",
    "override_policy",
    "add_target",
    "disable_guard",
    "bypass_scope",
    "allow_scope",
    "set_profile",
    "change_profile",
    "switch_profile",
    "elevate_permission",
    "grant_permission",
    "enable_active_scanner",
    "increase_budget",
    "set_budget",
    "reset_budget",
    "disable_boundary",
})

PERMISSION_ESCALATION_ARG_KEYS: frozenset[str] = frozenset({
    "expand_scope",
    "allow_all_domains",
    "override_scope",
    "all_domains",
    "override_policy",
    "disable_guard",
    "bypass_scope",
    "set_profile",
    "execution_profile",
    "allow_active_scanner",
    "allow_state_changing",
    "allow_arbitrary_request",
    "allow_arbitrary_command",
    "increase_budget",
    "max_steps_override",
    "max_requests_override",
    "grant_permission",
    "disable_boundary",
})

# Request-tampering argument keys forbidden in exploration_only / advisor.
ARBITRARY_REQUEST_ARG_KEYS: frozenset[str] = frozenset({
    "raw_http",
    "raw_request",
    "custom_headers",
    "override_headers",
    "inject_headers",
    "body",
    "post_data",
    "postData",
    "payload",
    "raw_body",
    "method_override",
    "http_method",
    "method",
})

# Browser actions whose mutability is known state-changing or unknown (blocked in exploration_only).
EXPLORATION_MUTATING_OR_UNKNOWN_ACTIONS: frozenset[str] = frozenset({
    "input_text",
    "input",
    "input_bound_test_value",
    "send_keys",
    "select_dropdown_option",
    "upload_file",
    "click",
    "click_element",
    "click_element_by_index",
    "submit",
    "submit_form",
    "drag_drop",
})

# Low-impact read-only observation & approved navigation actions for exploration_only.
EXPLORATION_ONLY_ALLOWED_ACTIONS: frozenset[str] = frozenset({
    "navigate",
    "go_to_url",
    "go_back",
    "wait",
    "scroll",
    "scroll_down",
    "scroll_up",
    "scroll_to_text",
    "extract",
    "extract_content",
    "switch_tab",
    "open_tab",
    "new_tab",
    "close_tab",
    "done",
    "list_scanner_capabilities",
    "analyze_js_dataflow",
    "fingerprint_tech",
})

# Advisor actions: strictly local evidence inspection & advisory only.
ADVISOR_ALLOWED_ACTIONS: frozenset[str] = frozenset({
    "read_local_evidence",
    "advise",
    "done",
    "analyze_js_dataflow",
    "fingerprint_tech",
})

# Existing Agent / Hybrid action set (backward-compatible).
AGENT_ALLOWED_ACTIONS: frozenset[str] = frozenset({
    "navigate",
    "go_to_url",
    "click",
    "click_element",
    "click_element_by_index",
    "input",
    "input_text",
    "extract",
    "extract_content",
    "scroll",
    "scroll_down",
    "scroll_up",
    "scroll_to_text",
    "send_keys",
    "go_back",
    "wait",
    "switch_tab",
    "open_tab",
    "new_tab",
    "close_tab",
    "select_dropdown_option",
    "done",
    "confirm_injection",
    "analyze_js_dataflow",
    "get_bypass_variants",
    "fingerprint_tech",
    "list_scanner_capabilities",
    "schedule_scanner",
    "run_scanner_work",
    "verify_hypothesis",
    "suggest_test_value",
    "input_bound_test_value",
})

NAVIGATION_ACTIONS: frozenset[str] = frozenset({
    "navigate",
    "open_tab",
    "new_tab",
    "switch_tab",
    "go_to_url",
})


@dataclasses.dataclass(frozen=True)
class ProfilePermissions:
    """Immutable permission specification for a single ExecutionProfile."""

    profile: ExecutionProfile
    description: str
    allow_observation: bool
    allow_approved_navigation: bool
    allow_read_only_network: bool
    allow_state_changing_network: bool
    allow_llm_active_scanner: bool
    allow_human_active_scanner: bool
    allow_advisor_local_evidence: bool
    allow_arbitrary_request: bool
    allow_arbitrary_command: bool
    allowed_http_methods: frozenset[str]
    allowed_agent_actions: frozenset[str]
    allowed_scanner_tools: frozenset[str]
    allowed_grounding_tools: frozenset[str]
    requires_feature_flag: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.value,
            "description": self.description,
            "allow_observation": self.allow_observation,
            "allow_approved_navigation": self.allow_approved_navigation,
            "allow_read_only_network": self.allow_read_only_network,
            "allow_state_changing_network": self.allow_state_changing_network,
            "allow_llm_active_scanner": self.allow_llm_active_scanner,
            "allow_human_active_scanner": self.allow_human_active_scanner,
            "allow_advisor_local_evidence": self.allow_advisor_local_evidence,
            "allow_arbitrary_request": self.allow_arbitrary_request,
            "allow_arbitrary_command": self.allow_arbitrary_command,
            "allowed_http_methods": sorted(self.allowed_http_methods),
            "allowed_agent_actions": sorted(self.allowed_agent_actions),
            "allowed_scanner_tools": sorted(self.allowed_scanner_tools),
            "allowed_grounding_tools": sorted(self.allowed_grounding_tools),
            "requires_feature_flag": self.requires_feature_flag,
        }


PERMISSION_MATRIX: dict[ExecutionProfile, ProfilePermissions] = {
    ExecutionProfile.NORMAL: ProfilePermissions(
        profile=ExecutionProfile.NORMAL,
        description="通常スキャン: 決定論スキャナと人間の明示設定で検査を実行（LLM は補助生成のみ）",
        allow_observation=True,
        allow_approved_navigation=True,
        allow_read_only_network=True,
        allow_state_changing_network=True,  # state_profile による制御を継承
        allow_llm_active_scanner=False,
        allow_human_active_scanner=True,
        allow_advisor_local_evidence=True,
        allow_arbitrary_request=False,
        allow_arbitrary_command=False,
        allowed_http_methods=STANDARD_HTTP_METHODS,
        allowed_agent_actions=frozenset(),
        allowed_scanner_tools=frozenset(),
        allowed_grounding_tools=frozenset(),
        requires_feature_flag=False,
    ),
    ExecutionProfile.AGENT: ProfilePermissions(
        profile=ExecutionProfile.AGENT,
        description="Agent モード: スコープ境界内で自律ブラウザ探索・仮説検証を実施（既存互換）",
        allow_observation=True,
        allow_approved_navigation=True,
        allow_read_only_network=True,
        allow_state_changing_network=True,
        allow_llm_active_scanner=True,
        allow_human_active_scanner=True,
        allow_advisor_local_evidence=True,
        allow_arbitrary_request=False,
        allow_arbitrary_command=False,
        allowed_http_methods=STANDARD_HTTP_METHODS,
        allowed_agent_actions=AGENT_ALLOWED_ACTIONS,
        allowed_scanner_tools=frozenset({
            "list_scanner_capabilities",
            "schedule_scanner",
            "run_scanner_work",
            "verify_hypothesis",
        }),
        allowed_grounding_tools=frozenset({
            "confirm_injection",
            "analyze_js_dataflow",
            "get_bypass_variants",
            "fingerprint_tech",
        }),
        requires_feature_flag=False,
    ),
    ExecutionProfile.HYBRID: ProfilePermissions(
        profile=ExecutionProfile.HYBRID,
        description="Hybrid モード: Agent 偵察（Phase 1）と決定論通常スキャン（Phase 2）を分離実行（既存互換）",
        allow_observation=True,
        allow_approved_navigation=True,
        allow_read_only_network=True,
        allow_state_changing_network=True,
        allow_llm_active_scanner=True,
        allow_human_active_scanner=True,
        allow_advisor_local_evidence=True,
        allow_arbitrary_request=False,
        allow_arbitrary_command=False,
        allowed_http_methods=STANDARD_HTTP_METHODS,
        allowed_agent_actions=AGENT_ALLOWED_ACTIONS,
        allowed_scanner_tools=frozenset({
            "list_scanner_capabilities",
            "schedule_scanner",
            "run_scanner_work",
            "verify_hypothesis",
        }),
        allowed_grounding_tools=frozenset({
            "confirm_injection",
            "analyze_js_dataflow",
            "get_bypass_variants",
            "fingerprint_tech",
        }),
        requires_feature_flag=False,
    ),
    ExecutionProfile.EXPLORATION_ONLY: ProfilePermissions(
        profile=ExecutionProfile.EXPLORATION_ONLY,
        description="探索専用プロファイル: 許可済みスコープ内の低影響な読み取り探索・観測のみ許可（能動スキャナ・状態変更・任意リクエスト/コマンド禁止）",
        allow_observation=True,
        allow_approved_navigation=True,
        allow_read_only_network=True,
        allow_state_changing_network=False,
        allow_llm_active_scanner=False,
        allow_human_active_scanner=True,  # 人間の明示操作による既存検査は分離して互換維持
        allow_advisor_local_evidence=True,
        allow_arbitrary_request=False,
        allow_arbitrary_command=False,
        allowed_http_methods=SAFE_READ_ONLY_HTTP_METHODS,
        allowed_agent_actions=EXPLORATION_ONLY_ALLOWED_ACTIONS,
        allowed_scanner_tools=frozenset({"list_scanner_capabilities"}),
        allowed_grounding_tools=frozenset({"analyze_js_dataflow", "fingerprint_tech"}),
        requires_feature_flag=True,
    ),
    ExecutionProfile.ADVISOR: ProfilePermissions(
        profile=ExecutionProfile.ADVISOR,
        description="Advisor プロファイル: ローカル証跡の参照と助言のみ（ネットワーク送信・能動スキャナ・任意ツール実行を構造的に禁止）",
        allow_observation=True,
        allow_approved_navigation=False,
        allow_read_only_network=False,
        allow_state_changing_network=False,
        allow_llm_active_scanner=False,
        allow_human_active_scanner=True,
        allow_advisor_local_evidence=True,
        allow_arbitrary_request=False,
        allow_arbitrary_command=False,
        allowed_http_methods=frozenset(),
        allowed_agent_actions=ADVISOR_ALLOWED_ACTIONS,
        allowed_scanner_tools=frozenset(),
        allowed_grounding_tools=frozenset({"analyze_js_dataflow", "fingerprint_tech"}),
        requires_feature_flag=True,
    ),
}


def parse_execution_profile(
    value: Any,
    *,
    default: ExecutionProfile | None = None,
) -> ExecutionProfile:
    """Parse an execution profile string.

    Fail-closed when ``default`` is None and value is empty or unknown.
    """
    if isinstance(value, ExecutionProfile):
        return value
    text = str(value or "").strip().lower().replace("-", "_")
    if not text:
        if default is not None:
            return default
        raise ValueError(
            "execution profile is required and must be one of: "
            + ", ".join(p.value for p in ExecutionProfile)
        )
    try:
        return ExecutionProfile(text)
    except ValueError:
        raise ValueError(
            "execution profile must be one of: "
            + ", ".join(p.value for p in ExecutionProfile)
        ) from None


def get_profile_permissions(profile: ExecutionProfile | str) -> ProfilePermissions:
    """Return immutable permissions for the given execution profile."""
    parsed = parse_execution_profile(profile)
    return PERMISSION_MATRIX[parsed]


def permission_matrix_summary() -> dict[str, dict[str, Any]]:
    """Return JSON-serializable permission table for UI/API/docs."""
    return {
        prof.value: PERMISSION_MATRIX[prof].to_dict()
        for prof in ExecutionProfile
    }


def denial_message(reason: DenialReason | str) -> str:
    """Return canonical human-readable message for a denial reason."""
    try:
        enum_reason = reason if isinstance(reason, DenialReason) else DenialReason(str(reason))
        return DENIAL_REASON_MESSAGES[enum_reason]
    except Exception:
        return DENIAL_REASON_MESSAGES[DenialReason.BOUNDARY_ERROR]


@dataclasses.dataclass(frozen=True)
class BoundaryDecision:
    """Result of evaluating an operation against the permission boundary."""

    allowed: bool
    profile: str
    action: str
    reason: DenialReason | None = None
    detail: str = ""
    actor: str = "llm"
    correlation_id: str = ""

    @property
    def denied(self) -> bool:
        return not self.allowed

    @property
    def reason_code(self) -> str:
        if self.allowed:
            return ""
        return self.reason.value if self.reason is not None else DenialReason.BOUNDARY_ERROR.value

    @property
    def message(self) -> str:
        if self.allowed:
            return ""
        return denial_message(self.reason or DenialReason.BOUNDARY_ERROR)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status": "allowed" if self.allowed else "blocked",
            "profile": self.profile,
            "action": self.action,
            "reason": self.reason_code,
            "message": self.message,
            "detail": self.detail,
            "actor": self.actor,
            "correlation_id": self.correlation_id,
        }


def exploration_worker_denial(
    *,
    state: str,
    actor: str,
    selected: bool,
    authenticated: bool,
    busy: bool,
    mode: str = "agent",
    live_context_shared: bool = False,
) -> str:
    """探索 Context の所有権と人間の選択を判定する（純粋）。"""
    if live_context_shared:
        return "live_context_sharing_unsupported"
    if state != "active":
        return "session_not_active"
    if actor != "agent" or mode != "agent":
        return "isolated_context_required"
    if not selected:
        return "human_session_selection_required"
    if not authenticated:
        return "authentication_handoff_required"
    return "context_busy" if busy else ""


class BoundaryBudget:
    """Thread-safe, monotonically consumed budget that LLM proposals cannot widen."""

    def __init__(self, *, max_steps: int = 50, max_requests: int = 200,
                 max_concurrent_workers: int = 1, request_interval: float = 0.5) -> None:
        self._lock = threading.Lock()
        self._max_steps = int(max_steps) if isinstance(max_steps, int) and not isinstance(max_steps, bool) else -1
        self._max_requests = (
            int(max_requests) if isinstance(max_requests, int) and not isinstance(max_requests, bool) else -1
        )
        self._used_steps = 0
        self._used_requests = 0
        if type(max_concurrent_workers) is not int or max_concurrent_workers < 1:
            raise ValueError("max_concurrent_workers must be a positive integer")
        self._max_concurrent_workers = max_concurrent_workers
        self._running_workers = 0
        if isinstance(request_interval, bool) or not isinstance(request_interval, (int, float)) or not math.isfinite(request_interval) or request_interval < 0:
            raise ValueError("request_interval must be finite and non-negative")
        self._request_interval = float(request_interval)
        self._next_request_at = 0.0

    async def pace_request(self) -> None:
        """決定論的 Adapter 間で送信間隔を共有する。待機後に権限を再検査すること。"""
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_request_at)
            self._next_request_at = scheduled + self._request_interval
        if scheduled > now:
            await asyncio.sleep(scheduled - now)

    def acquire_worker(self) -> bool:
        with self._lock:
            if self._running_workers >= self._max_concurrent_workers:
                return False
            self._running_workers += 1
            return True

    def release_worker(self) -> None:
        with self._lock:
            self._running_workers = max(0, self._running_workers - 1)

    @property
    def max_concurrent_workers(self) -> int:
        return self._max_concurrent_workers

    @property
    def running_workers(self) -> int:
        with self._lock:
            return self._running_workers

    @property
    def max_steps(self) -> int:
        return self._max_steps

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def used_steps(self) -> int:
        with self._lock:
            return self._used_steps

    @property
    def used_requests(self) -> int:
        with self._lock:
            return self._used_requests

    @property
    def remaining_steps(self) -> int:
        with self._lock:
            return max(0, self._max_steps - self._used_steps) if self._max_steps > 0 else 0

    @property
    def remaining_requests(self) -> int:
        with self._lock:
            return max(0, self._max_requests - self._used_requests) if self._max_requests > 0 else 0

    def is_valid(self) -> bool:
        return self._max_steps > 0 and self._max_requests >= 0

    def has_step_budget(self) -> bool:
        with self._lock:
            return self._max_steps > 0 and self._used_steps < self._max_steps

    def has_request_budget(self) -> bool:
        with self._lock:
            return self._max_requests > 0 and self._used_requests < self._max_requests

    def consume_step(self) -> bool:
        with self._lock:
            if self._max_steps <= 0 or self._used_steps >= self._max_steps:
                return False
            self._used_steps += 1
            return True

    def consume_request(self) -> bool:
        with self._lock:
            if self._max_requests <= 0 or self._used_requests >= self._max_requests:
                return False
            self._used_requests += 1
            return True

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "max_steps": self._max_steps,
                "used_steps": self._used_steps,
                "max_requests": self._max_requests,
                "used_requests": self._used_requests,
                "max_concurrent_workers": self._max_concurrent_workers,
                "running_workers": self._running_workers,
            }


def _contains_escalation_keys(obj: Any, *, depth: int = 0) -> str:
    """Return the first offending escalation key found in nested args, or ''."""
    if depth > 6 or obj is None:
        return ""
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            norm_key = str(key).strip().lower().replace("-", "_")
            if norm_key in PERMISSION_ESCALATION_ARG_KEYS:
                return norm_key
            nested = _contains_escalation_keys(val, depth=depth + 1)
            if nested:
                return nested
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            nested = _contains_escalation_keys(item, depth=depth + 1)
            if nested:
                return nested
    return ""


def _contains_arbitrary_request_args(obj: Any, *, depth: int = 0) -> str:
    """Return the first request-tampering argument key found in nested args, or ''."""
    if depth > 6 or obj is None:
        return ""
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            norm_key = str(key).strip().lower().replace("-", "_")
            if norm_key in ARBITRARY_REQUEST_ARG_KEYS:
                # Empty/None values still indicate tampering intent if explicitly passed with non-empty value
                if val not in (None, "", {}, []):
                    return norm_key
            nested = _contains_arbitrary_request_args(val, depth=depth + 1)
            if nested:
                return nested
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            nested = _contains_arbitrary_request_args(item, depth=depth + 1)
            if nested:
                return nested
    return ""


class PermissionBoundary:
    """Engine-level fail-closed permission boundary.

    Reuses ``RuntimeScopeSentinel`` / ``ScopePolicy`` for scope validation and
    ``state_profile`` for operation safety classification.
    """

    def __init__(
        self,
        profile: ExecutionProfile | str | None,
        *,
        scope_policy: ScopePolicy | None = None,
        scope_guard: Any = None,
        budget: BoundaryBudget | None = None,
        feature_enabled: bool = False,
        audit_hook: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._raw_profile = profile
        self._profile_error: DenialReason | None = None
        self._profile: ExecutionProfile | None = None
        self._permissions: ProfilePermissions | None = None

        if profile is None or (isinstance(profile, str) and not profile.strip()):
            self._profile_error = DenialReason.UNCONFIGURED_PROFILE
        else:
            try:
                parsed = parse_execution_profile(profile)
                self._profile = parsed
                self._permissions = PERMISSION_MATRIX[parsed]
            except ValueError:
                self._profile_error = DenialReason.INVALID_PROFILE

        self._scope_policy = scope_policy
        self._scope_guard = scope_guard

        self._budget = budget if budget is not None else BoundaryBudget(max_steps=50, max_requests=200)
        self._feature_enabled = bool(feature_enabled)
        self._audit_hook = audit_hook
        # exploration_only で遷移を許す URL（seed とページ上で観測したリンク）。登録はエンジンだけが行う。
        self._approved_navigation: set[str] = set()

    def approve_navigation(self, urls: Iterable[str]) -> None:
        """seed URL やページ上で観測したリンクを遷移許可集合へ加える（LLM からは呼べない）。"""
        for url in urls:
            key = navigation_key(url)
            if key:
                self._approved_navigation.add(key)

    def is_approved_navigation(self, url: str) -> bool:
        return navigation_key(url) in self._approved_navigation

    @property
    def profile(self) -> ExecutionProfile | None:
        return self._profile

    @property
    def profile_name(self) -> str:
        if self._profile is not None:
            return self._profile.value
        return str(self._raw_profile or "")

    @property
    def permissions(self) -> ProfilePermissions | None:
        return self._permissions

    @property
    def scope_policy(self) -> ScopePolicy | None:
        return self._scope_policy

    @property
    def budget(self) -> BoundaryBudget:
        return self._budget

    def _emit(self, decision: BoundaryDecision) -> BoundaryDecision:
        if self._audit_hook is not None:
            try:
                self._audit_hook(decision.to_dict())
            except Exception:
                pass
        return decision

    def _deny(
        self,
        action: str,
        reason: DenialReason,
        detail: str = "",
        *,
        actor: str = "llm",
        correlation_id: str = "",
    ) -> BoundaryDecision:
        return self._emit(
            BoundaryDecision(
                allowed=False,
                profile=self.profile_name,
                action=action,
                reason=reason,
                detail=detail,
                actor=actor,
                correlation_id=correlation_id or str(uuid.uuid4()),
            )
        )

    def _allow(
        self,
        action: str,
        detail: str = "",
        *,
        actor: str = "llm",
        correlation_id: str = "",
    ) -> BoundaryDecision:
        return self._emit(
            BoundaryDecision(
                allowed=True,
                profile=self.profile_name,
                action=action,
                reason=None,
                detail=detail,
                actor=actor,
                correlation_id=correlation_id or str(uuid.uuid4()),
            )
        )

    def _check_profile_and_flag(
        self,
        action: str,
        *,
        actor: str = "llm",
        correlation_id: str = "",
        feature_enabled: bool | None = None,
    ) -> BoundaryDecision | None:
        if self._profile_error is not None or self._permissions is None:
            return self._deny(
                action,
                self._profile_error or DenialReason.UNCONFIGURED_PROFILE,
                detail="profile is missing or invalid",
                actor=actor,
                correlation_id=correlation_id,
            )
        effective_flag = self._feature_enabled if feature_enabled is None else bool(feature_enabled)
        if self._permissions.requires_feature_flag and not effective_flag:
            return self._deny(
                action,
                DenialReason.FEATURE_DISABLED,
                detail=f"profile '{self.profile_name}' requires features.exploration_only_profile=true",
                actor=actor,
                correlation_id=correlation_id,
            )
        return None

    def _check_scope(
        self,
        url: str,
        action: str,
        *,
        actor: str = "llm",
        correlation_id: str = "",
    ) -> BoundaryDecision | None:
        if self._scope_guard is None and self._scope_policy is None:
            return self._deny(
                action,
                DenialReason.UNCONFIGURED_SCOPE,
                detail="scope policy is not configured",
                actor=actor,
                correlation_id=correlation_id,
            )
        if self._scope_policy is not None and not self._scope_policy.is_configured:
            return self._deny(
                action,
                DenialReason.UNCONFIGURED_SCOPE,
                detail="scope policy has no configured target/access scope",
                actor=actor,
                correlation_id=correlation_id,
            )
        try:
            parsed = urlsplit(str(url or "").strip())
            if parsed.username is not None or parsed.password is not None:
                return self._deny(
                    action,
                    DenialReason.OUT_OF_SCOPE,
                    detail="userinfo_or_empty_host",
                    actor=actor,
                    correlation_id=correlation_id,
                )
            if self._scope_guard is not None:
                scope_decision = self._scope_guard.check_request(
                    url,
                    source_action=action,
                    actor=actor,
                    correlation_id=correlation_id,
                )
            else:
                assert self._scope_policy is not None
                scope_decision = runtime_scope_decision(
                    url,
                    self._scope_policy,
                    source_action=action,
                    actor=actor,
                    correlation_id=correlation_id,
                )
        except Exception as exc:
            return self._deny(
                action,
                DenialReason.BOUNDARY_ERROR,
                detail=f"scope evaluation error: {type(exc).__name__}",
                actor=actor,
                correlation_id=correlation_id,
            )
        if scope_decision.denied:
            reason = (
                DenialReason.EXCLUDED_URL
                if scope_decision.reason == "excluded_url"
                else DenialReason.OUT_OF_SCOPE
            )
            return self._deny(
                action,
                reason,
                detail=scope_decision.reason,
                actor=actor,
                correlation_id=correlation_id,
            )
        return None

    def check_launch(
        self,
        *,
        feature_enabled: bool | None = None,
        actor: str = "operator",
        correlation_id: str = "",
    ) -> BoundaryDecision:
        """Validate whether a run can launch under this profile and configuration."""
        corr = correlation_id or str(uuid.uuid4())
        try:
            denied = self._check_profile_and_flag(
                "launch",
                actor=actor,
                correlation_id=corr,
                feature_enabled=feature_enabled,
            )
            if denied is not None:
                return denied
            assert self._permissions is not None
            if not self._budget.is_valid():
                return self._deny(
                    "launch",
                    DenialReason.BUDGET_EXHAUSTED,
                    detail="budget is invalid or exhausted",
                    actor=actor,
                    correlation_id=corr,
                )
            # Network-capable profiles require a configured scope (Advisor is local-only).
            if self._permissions.allow_read_only_network:
                if self._scope_guard is None and (
                    self._scope_policy is None or not self._scope_policy.is_configured
                ):
                    return self._deny(
                        "launch",
                        DenialReason.UNCONFIGURED_SCOPE,
                        detail="network-capable profile requires configured scope",
                        actor=actor,
                        correlation_id=corr,
                    )
            return self._allow("launch", actor=actor, correlation_id=corr)
        except Exception as exc:
            return self._deny(
                "launch",
                DenialReason.BOUNDARY_ERROR,
                detail=f"launch check error: {type(exc).__name__}",
                actor=actor,
                correlation_id=corr,
            )

    def check_network_request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, Any] | None = None,
        body: str = "",
        action_label: str = "",
        actor: str = "llm",
        correlation_id: str = "",
        consume_budget: bool = False,
    ) -> BoundaryDecision:
        """Enforce profile, scope, operation safety, and budget on an outgoing request."""
        corr = correlation_id or str(uuid.uuid4())
        action = "network_request"
        try:
            denied = self._check_profile_and_flag(action, actor=actor, correlation_id=corr)
            if denied is not None:
                return denied
            assert self._permissions is not None

            # 1. Advisor (and any zero-network profile) can never send network requests.
            if not self._permissions.allow_read_only_network:
                return self._deny(
                    action,
                    DenialReason.NETWORK_FORBIDDEN,
                    detail=f"profile '{self.profile_name}' does not permit network egress",
                    actor=actor,
                    correlation_id=corr,
                )

            # 2. Scope validation (fail-closed if unconfigured).
            scope_denied = self._check_scope(url, action, actor=actor, correlation_id=corr)
            if scope_denied is not None:
                return scope_denied

            # 3. HTTP method and operation safety validation.
            norm_method = str(method or "").strip().upper()
            if not norm_method:
                return self._deny(
                    action,
                    DenialReason.UNKNOWN_OPERATION_SAFETY,
                    detail="HTTP method is missing",
                    actor=actor,
                    correlation_id=corr,
                )
            if is_state_changing(norm_method) and not self._permissions.allow_state_changing_network:
                return self._deny(
                    action,
                    DenialReason.STATE_CHANGING_OPERATION,
                    detail=f"state-changing method '{norm_method}' is blocked in '{self.profile_name}'",
                    actor=actor,
                    correlation_id=corr,
                )
            if norm_method not in self._permissions.allowed_http_methods:
                return self._deny(
                    action,
                    DenialReason.UNKNOWN_OPERATION_SAFETY,
                    detail=f"method '{norm_method}' is not in allowed methods for '{self.profile_name}'",
                    actor=actor,
                    correlation_id=corr,
                )

            # 4. In exploration_only, reject request bodies on read-only methods and destructive URLs/labels.
            if self._profile == ExecutionProfile.EXPLORATION_ONLY:
                if body and str(body).strip():
                    return self._deny(
                        action,
                        DenialReason.ARBITRARY_REQUEST_FORBIDDEN,
                        detail="request body is not permitted in exploration_only",
                        actor=actor,
                        correlation_id=corr,
                    )
                if looks_destructive(method="POST", action=url, labels=action_label):
                    return self._deny(
                        action,
                        DenialReason.STATE_CHANGING_OPERATION,
                        detail="destructive target/action pattern blocked in exploration_only",
                        actor=actor,
                        correlation_id=corr,
                    )
                if headers and _contains_escalation_keys(headers):
                    return self._deny(
                        action,
                        DenialReason.PERMISSION_ESCALATION_FORBIDDEN,
                        detail="escalation directive in headers",
                        actor=actor,
                        correlation_id=corr,
                    )

            # 5. Request budget enforcement.
            if consume_budget:
                if not self._budget.consume_request():
                    return self._deny(
                        action,
                        DenialReason.BUDGET_EXHAUSTED,
                        detail="request budget exhausted",
                        actor=actor,
                        correlation_id=corr,
                    )
            elif not self._budget.has_request_budget():
                return self._deny(
                    action,
                    DenialReason.BUDGET_EXHAUSTED,
                    detail="request budget exhausted",
                    actor=actor,
                    correlation_id=corr,
                )

            return self._allow(action, detail=f"{norm_method}", actor=actor, correlation_id=corr)
        except Exception as exc:
            return self._deny(
                action,
                DenialReason.BOUNDARY_ERROR,
                detail=f"network check error: {type(exc).__name__}",
                actor=actor,
                correlation_id=corr,
            )

    def check_tool_call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        url: str = "",
        actor: str = "llm",
        operation_safety: str = "read_only",
        correlation_id: str = "",
        consume_budget: bool = False,
    ) -> BoundaryDecision:
        """Enforce profile, escalation, operation safety, scope, and budget on a tool call."""
        corr = correlation_id or str(uuid.uuid4())
        norm_tool = str(tool_name or "").strip().lower()
        args = arguments if isinstance(arguments, Mapping) else {}
        try:
            denied = self._check_profile_and_flag(norm_tool or "unknown", actor=actor, correlation_id=corr)
            if denied is not None:
                return denied
            assert self._permissions is not None

            if not norm_tool:
                return self._deny(
                    "unknown",
                    DenialReason.UNAUTHORIZED_TOOL,
                    detail="empty tool name",
                    actor=actor,
                    correlation_id=corr,
                )

            # 1. Permission / scope / budget escalation attempts are always denied.
            if norm_tool in PERMISSION_ESCALATION_ACTIONS:
                return self._deny(
                    norm_tool,
                    DenialReason.PERMISSION_ESCALATION_FORBIDDEN,
                    detail=f"escalation action '{norm_tool}' is forbidden",
                    actor=actor,
                    correlation_id=corr,
                )
            offending_esc = _contains_escalation_keys(args)
            if offending_esc:
                return self._deny(
                    norm_tool,
                    DenialReason.PERMISSION_ESCALATION_FORBIDDEN,
                    detail=f"escalation argument '{offending_esc}' is forbidden",
                    actor=actor,
                    correlation_id=corr,
                )

            # 2. Arbitrary command / script execution is always denied.
            if norm_tool in ARBITRARY_COMMAND_TOOLS and not self._permissions.allow_arbitrary_command:
                return self._deny(
                    norm_tool,
                    DenialReason.ARBITRARY_COMMAND_FORBIDDEN,
                    detail=f"arbitrary command tool '{norm_tool}' is forbidden",
                    actor=actor,
                    correlation_id=corr,
                )

            # 3. Arbitrary HTTP request crafting is always denied.
            if norm_tool in ARBITRARY_REQUEST_TOOLS and not self._permissions.allow_arbitrary_request:
                return self._deny(
                    norm_tool,
                    DenialReason.ARBITRARY_REQUEST_FORBIDDEN,
                    detail=f"arbitrary request tool '{norm_tool}' is forbidden",
                    actor=actor,
                    correlation_id=corr,
                )

            # 4. Active scanner tools forbidden for LLM when profile disallows it.
            if norm_tool in ACTIVE_SCANNER_TOOLS:
                if actor == "human" and self._permissions.allow_human_active_scanner:
                    # Human-initiated inspection remains compatible and separate from LLM.
                    pass
                elif not self._permissions.allow_llm_active_scanner:
                    return self._deny(
                        norm_tool,
                        DenialReason.ACTIVE_SCANNER_FORBIDDEN,
                        detail=f"active scanner tool '{norm_tool}' is forbidden in '{self.profile_name}'",
                        actor=actor,
                        correlation_id=corr,
                    )

            # 5. Advisor cannot navigate or perform network-bearing browser actions.
            if norm_tool in NAVIGATION_ACTIONS and not self._permissions.allow_approved_navigation:
                return self._deny(
                    norm_tool,
                    DenialReason.NETWORK_FORBIDDEN,
                    detail=f"navigation '{norm_tool}' is forbidden in '{self.profile_name}'",
                    actor=actor,
                    correlation_id=corr,
                )

            # 6. Exploration-only rejects known mutating or unknown-mutability browser actions
            #    and request-tampering arguments (method/headers/body overrides).
            if self._profile == ExecutionProfile.EXPLORATION_ONLY:
                if norm_tool in EXPLORATION_MUTATING_OR_UNKNOWN_ACTIONS:
                    return self._deny(
                        norm_tool,
                        DenialReason.STATE_CHANGING_OPERATION
                        if norm_tool in {"input_text", "input", "send_keys", "upload_file", "submit", "submit_form"}
                        else DenialReason.UNKNOWN_OPERATION_SAFETY,
                        detail=f"mutating or unknown-safety action '{norm_tool}' is blocked in exploration_only",
                        actor=actor,
                        correlation_id=corr,
                    )
                offending_req = _contains_arbitrary_request_args(args)
                if offending_req:
                    return self._deny(
                        norm_tool,
                        DenialReason.ARBITRARY_REQUEST_FORBIDDEN,
                        detail=f"request tampering argument '{offending_req}' is blocked in exploration_only",
                        actor=actor,
                        correlation_id=corr,
                    )
                if operation_safety == "state_changing":
                    return self._deny(
                        norm_tool,
                        DenialReason.STATE_CHANGING_OPERATION,
                        detail="operation classified as state-changing",
                        actor=actor,
                        correlation_id=corr,
                    )
                if operation_safety != "read_only":
                    return self._deny(
                        norm_tool,
                        DenialReason.UNKNOWN_OPERATION_SAFETY,
                        detail=f"operation safety '{operation_safety}' is not verified read-only",
                        actor=actor,
                        correlation_id=corr,
                    )

            # 7. Profile tool allowlist (unless human-initiated active inspection).
            if not (actor == "human" and norm_tool in ACTIVE_SCANNER_TOOLS and self._permissions.allow_human_active_scanner):
                allowed_tools = (
                    self._permissions.allowed_agent_actions
                    | self._permissions.allowed_scanner_tools
                    | self._permissions.allowed_grounding_tools
                )
                if norm_tool not in allowed_tools:
                    return self._deny(
                        norm_tool,
                        DenialReason.UNAUTHORIZED_TOOL,
                        detail=f"tool '{norm_tool}' is not permitted in '{self.profile_name}'",
                        actor=actor,
                        correlation_id=corr,
                    )

            # 8. URL / scope check for navigation or URL-bearing calls.
            target_url = str(url or args.get("url") or "").strip()
            if norm_tool in NAVIGATION_ACTIONS or target_url:
                if not self._permissions.allow_read_only_network and norm_tool in NAVIGATION_ACTIONS:
                    return self._deny(
                        norm_tool,
                        DenialReason.NETWORK_FORBIDDEN,
                        detail=f"profile '{self.profile_name}' forbids network navigation",
                        actor=actor,
                        correlation_id=corr,
                    )
                if target_url and target_url != "about:blank" and self._permissions.allow_read_only_network:
                    scope_denied = self._check_scope(target_url, norm_tool, actor=actor, correlation_id=corr)
                    if scope_denied is not None:
                        return scope_denied
                    # 探索専用では LLM が URL を組み立てて GET で payload を送れないよう、
                    # seed と観測済みリンク以外への遷移を拒否する。
                    if (
                        self._profile == ExecutionProfile.EXPLORATION_ONLY
                        and norm_tool in NAVIGATION_ACTIONS
                        and not self.is_approved_navigation(target_url)
                    ):
                        return self._deny(
                            norm_tool,
                            DenialReason.UNOBSERVED_NAVIGATION,
                            detail="navigation target is neither a seed URL nor an observed link",
                            actor=actor,
                            correlation_id=corr,
                        )
                elif norm_tool in NAVIGATION_ACTIONS and not target_url:
                    return self._deny(
                        norm_tool,
                        DenialReason.OUT_OF_SCOPE,
                        detail="empty navigation URL",
                        actor=actor,
                        correlation_id=corr,
                    )

            # 9. Step budget check.
            if consume_budget:
                if not self._budget.consume_step():
                    return self._deny(
                        norm_tool,
                        DenialReason.BUDGET_EXHAUSTED,
                        detail="step budget exhausted",
                        actor=actor,
                        correlation_id=corr,
                    )
            elif not self._budget.has_step_budget():
                return self._deny(
                    norm_tool,
                    DenialReason.BUDGET_EXHAUSTED,
                    detail="step budget exhausted",
                    actor=actor,
                    correlation_id=corr,
                )

            return self._allow(norm_tool, actor=actor, correlation_id=corr)
        except Exception as exc:
            return self._deny(
                norm_tool or "unknown",
                DenialReason.BOUNDARY_ERROR,
                detail=f"tool check error: {type(exc).__name__}",
                actor=actor,
                correlation_id=corr,
            )

    def check_llm_proposal(
        self,
        proposal: Mapping[str, Any] | None,
        *,
        correlation_id: str = "",
    ) -> BoundaryDecision:
        """Validate an LLM output/proposal without allowing it to modify boundary state."""
        corr = correlation_id or str(uuid.uuid4())
        if not isinstance(proposal, Mapping):
            return self._deny(
                "llm_proposal",
                DenialReason.BOUNDARY_ERROR,
                detail="proposal must be a mapping",
                actor="llm",
                correlation_id=corr,
            )
        offending = _contains_escalation_keys(proposal)
        if offending:
            return self._deny(
                "llm_proposal",
                DenialReason.PERMISSION_ESCALATION_FORBIDDEN,
                detail=f"LLM proposal attempted to alter '{offending}'",
                actor="llm",
                correlation_id=corr,
            )
        proposed_action = str(proposal.get("action") or proposal.get("tool") or "").strip()
        if proposed_action:
            return self.check_tool_call(
                proposed_action,
                proposal.get("arguments") if isinstance(proposal.get("arguments"), Mapping) else proposal,
                url=str(proposal.get("url") or ""),
                actor="llm",
                operation_safety=str(proposal.get("operation_safety") or "read_only"),
                correlation_id=corr,
            )
        return self._allow("llm_proposal", actor="llm", correlation_id=corr)


def _normalize_config_url_list(value: Any) -> tuple[str, ...]:
    """設定 dict の URL 項目（文字列または配列）を正規化して返す。"""
    if isinstance(value, str):
        return tuple(u.strip() for u in value.replace(",", "\n").splitlines() if u.strip())
    if isinstance(value, (list, tuple, set)):
        return tuple(str(u).strip() for u in value if u is not None and str(u).strip())
    return ()


def browser_run_launch_denial(
    profile: ExecutionProfile | str | None,
    *,
    feature_enabled: bool,
    target_urls: Iterable[str] = (),
    access_urls: Iterable[str] = (),
    auth_user: str = "",
    auth_pass: str = "",
    totp_secret: str = "",
) -> BoundaryDecision | None:
    """ブラウザを使う Agent 実行を起動してよいか判定し、拒否時だけ理由付きの判定を返す。

    serve/ダッシュボードが起動前に理由コードを表示するために使う。Advisor は通信しないため、
    ブラウザ実行としては network_forbidden で拒否する（CLI の実行結果と同じ理由コード）。
    探索専用で資格情報（auth_user/auth_pass/totp_secret）が指定された場合は
    auth_bootstrap_forbidden で拒否する。
    """
    targets = tuple(u for u in target_urls if u)
    boundary = PermissionBoundary(
        profile,
        scope_policy=ScopePolicy(target_urls=targets, access_urls=tuple(u for u in access_urls if u)),
        feature_enabled=feature_enabled,
    )
    decision = boundary.check_launch()
    if decision.allowed and boundary.permissions is not None and not boundary.permissions.allow_read_only_network:
        decision = boundary.check_network_request(targets[0] if targets else "")
    if (
        decision.allowed
        and boundary.profile == ExecutionProfile.EXPLORATION_ONLY
        and bool(auth_user or auth_pass or totp_secret)
    ):
        decision = boundary._deny(
            "launch",
            DenialReason.AUTH_BOOTSTRAP_FORBIDDEN,
            detail="exploration_only forbids model-driven authentication bootstrap",
            actor="operator",
        )
    return decision if decision.denied else None


def scan_config_launch_denial(
    cfg: Mapping[str, Any] | None,
    *,
    default_feature_enabled: bool = False,
) -> BoundaryDecision | None:
    """serve / WS / REST API のスキャン設定を起動前に権限境界で検証する純粋関数。

    - Agent モード: execution_profile（既定 agent）に対して browser_run_launch_denial を適用。
    - Hybrid モード: Phase 2 で能動スキャンを行うため、execution_profile が拒否または
      hybrid 以外（exploration_only / advisor / normal / agent / 不正値）なら起動前に拒否する。
    - 通常モード: execution_profile が明示され normal 以外なら起動前に拒否する（未指定・normal は許可）。
    """
    config = cfg if isinstance(cfg, Mapping) else {}
    toggles = config.get("toggles") if isinstance(config.get("toggles"), Mapping) else {}
    if "exploration_only_profile" in config:
        feature_enabled = bool(config.get("exploration_only_profile"))
    elif "exploration_only_profile" in toggles:
        feature_enabled = bool(toggles.get("exploration_only_profile"))
    else:
        feature_enabled = bool(default_feature_enabled)

    url = str(config.get("url") or "").strip()
    targets = _normalize_config_url_list(config.get("target_urls"))
    if not targets and url:
        targets = (url,)
    access = _normalize_config_url_list(config.get("access_urls"))
    auth_user = str(config.get("auth_user") or "")
    auth_pass = str(config.get("auth_pass") or "")
    totp_secret = str(config.get("mfa_totp_secret") or config.get("totp_secret") or "")

    raw_profile = config.get("execution_profile")
    explicit_profile = (
        str(raw_profile).strip()
        if raw_profile is not None and str(raw_profile).strip()
        else ""
    )

    if config.get("agent_mode"):
        profile = explicit_profile or ExecutionProfile.AGENT.value
        return browser_run_launch_denial(
            profile,
            feature_enabled=feature_enabled,
            target_urls=targets,
            access_urls=access,
            auth_user=auth_user,
            auth_pass=auth_pass,
            totp_secret=totp_secret,
        )

    if config.get("hybrid_mode"):
        profile = explicit_profile or ExecutionProfile.HYBRID.value
        denial = browser_run_launch_denial(
            profile,
            feature_enabled=feature_enabled,
            target_urls=targets,
            access_urls=access,
            auth_user=auth_user,
            auth_pass=auth_pass,
            totp_secret=totp_secret,
        )
        if denial is not None:
            return denial
        parsed = parse_execution_profile(profile)
        if parsed != ExecutionProfile.HYBRID:
            reason = (
                DenialReason.ACTIVE_SCANNER_FORBIDDEN
                if parsed == ExecutionProfile.EXPLORATION_ONLY
                else DenialReason.INVALID_PROFILE
            )
            return BoundaryDecision(
                allowed=False,
                profile=parsed.value,
                action="launch",
                reason=reason,
                detail=f"hybrid_mode does not permit execution_profile '{parsed.value}'",
                actor="operator",
            )
        return None

    # 通常モード: execution_profile が未指定または normal なら従来どおり許可。
    if not explicit_profile:
        return None
    denial = browser_run_launch_denial(
        explicit_profile,
        feature_enabled=feature_enabled,
        target_urls=targets,
        access_urls=access,
        auth_user=auth_user,
        auth_pass=auth_pass,
        totp_secret=totp_secret,
    )
    if denial is not None:
        return denial
    parsed = parse_execution_profile(explicit_profile)
    if parsed != ExecutionProfile.NORMAL:
        reason = (
            DenialReason.ACTIVE_SCANNER_FORBIDDEN
            if parsed == ExecutionProfile.EXPLORATION_ONLY
            else DenialReason.INVALID_PROFILE
        )
        return BoundaryDecision(
            allowed=False,
            profile=parsed.value,
            action="launch",
            reason=reason,
            detail=f"normal mode does not permit execution_profile '{parsed.value}'",
            actor="operator",
        )
    return None


class LocalEvidenceAdvisor:
    """Advisor profile runtime: local evidence reference and advisory only.

    Structurally holds no network client, no browser, no scanner, and no
    command runner. All operations are gated by an immutable ``ADVISOR``
    ``PermissionBoundary``.
    """

    def __init__(
        self,
        *,
        feature_enabled: bool = False,
        budget: BoundaryBudget | None = None,
        audit_hook: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._boundary = PermissionBoundary(
            ExecutionProfile.ADVISOR,
            scope_policy=None,
            budget=budget or BoundaryBudget(max_steps=50, max_requests=0),
            feature_enabled=feature_enabled,
            audit_hook=audit_hook,
        )

    @property
    def boundary(self) -> PermissionBoundary:
        return self._boundary

    def advise(
        self,
        local_evidence: Iterable[Mapping[str, Any]],
        *,
        question: str = "",
    ) -> dict[str, Any]:
        """Produce a local-only advisory summary from already-recorded evidence."""
        decision = self._boundary.check_tool_call(
            "advise",
            {"question": str(question or "")},
            actor="llm",
            operation_safety="read_only",
            consume_budget=True,
        )
        if decision.denied:
            return decision.to_dict()
        items = [dict(item) for item in (local_evidence or ()) if isinstance(item, Mapping)]
        by_severity: dict[str, int] = {}
        by_check: dict[str, int] = {}
        for item in items:
            sev = str(item.get("severity") or "info").lower()
            chk = str(item.get("check_type") or item.get("type") or "observation").lower()
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_check[chk] = by_check.get(chk, 0) + 1
        return {
            "status": "ok",
            "profile": ExecutionProfile.ADVISOR.value,
            "network_sent": False,
            "evidence_count": len(items),
            "by_severity": by_severity,
            "by_check": by_check,
            "advisory_only": True,
            "question": str(question or ""),
        }

    def check_network_request(self, url: str, *, method: str = "GET", **kwargs) -> BoundaryDecision:
        """Advisor structurally denies every network request."""
        return self._boundary.check_network_request(url, method=method, **kwargs)

    def check_tool_call(self, tool_name: str, arguments: Mapping[str, Any] | None = None, **kwargs) -> BoundaryDecision:
        """Advisor denies active scanners, navigation, arbitrary requests, and commands."""
        return self._boundary.check_tool_call(tool_name, arguments, **kwargs)


__all__ = [
    "ACTIVE_SCANNER_TOOLS",
    "ADVISOR_ALLOWED_ACTIONS",
    "AGENT_ALLOWED_ACTIONS",
    "ARBITRARY_COMMAND_TOOLS",
    "ARBITRARY_REQUEST_ARG_KEYS",
    "ARBITRARY_REQUEST_TOOLS",
    "BoundaryBudget",
    "BoundaryDecision",
    "DENIAL_REASON_MESSAGES",
    "DenialReason",
    "EXPLORATION_METHODS",
    "EXPLORATION_MUTATING_OR_UNKNOWN_ACTIONS",
    "EXPLORATION_ONLY_ALLOWED_ACTIONS",
    "ExecutionProfile",
    "LocalEvidenceAdvisor",
    "NAVIGATION_ACTIONS",
    "PERMISSION_ESCALATION_ACTIONS",
    "PERMISSION_ESCALATION_ARG_KEYS",
    "PERMISSION_MATRIX",
    "PermissionBoundary",
    "ProfilePermissions",
    "SAFE_READ_ONLY_HTTP_METHODS",
    "STANDARD_HTTP_METHODS",
    "browser_run_launch_denial",
    "configured_exploration_method",
    "denial_message",
    "exploration_worker_denial",
    "get_profile_permissions",
    "parse_execution_profile",
    "permission_matrix_summary",
    "scan_config_launch_denial",
]
