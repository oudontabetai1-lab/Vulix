"""共通ワークスペース（作業ビュー・支援方式・移行・隔離）の正本モデル（純粋関数）。

固定 5 モード案は採用せず、同一 Assessment の中で
「観測 / 探索 / 検査 / レビュー」の作業ビューと
「手動 / ルールベース / AI 支援」の支援方式を独立して扱う。

不変条件:
- ビュー移動だけでは開始・再開・再送・権限変更を起こさない。
- 支援方式と作業ビューを組み合わせても権限を合算（拡大）しない。
- Hybrid は独立した新規選択肢から外し、旧 Normal / Agent / Hybrid の
  設定・履歴・出自と切り戻し可能性を維持する。
- コパイロットは全ビューで任意かつ読取専用（対象通信ゼロ・ツール実行なし）。
- 外部送信の同意、機密最小化、予算は既存 llm_privacy / llm_runtime と独立判定する。
- 別 Assessment・別認証主体へ選択・機密・下書き・許可を持ち越さない。
- 遅れて届いた結果は常に元の実行に紐づける。
- 権限を下げる（より狭いプロファイルへ戻す）遷移は常に許可する。
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import math
import re
import secrets
import threading
import time
from typing import Any, Mapping

from wscan.llm_privacy import LLMPrivacyPolicy, evaluate_egress_policy, resolve_provider_endpoint
from wscan.permission_boundary import (
    DenialReason,
    ExecutionProfile,
    PERMISSION_MATRIX,
    PermissionBoundary,
    denial_message,
    parse_execution_profile,
)
from wscan.runtime_scope_guard import ScopePolicy
from wscan.url_scope import redact_nested_config_urls

WORKSPACE_MODEL_VERSION = "1.0"

# 作業ビュー（表示・作業の軸。実行権限の種類と 1:1 対応させない）
WORK_VIEW_IDS: tuple[str, ...] = ("observe", "explore", "inspect", "review")
PASSIVE_WORK_VIEWS: frozenset[str] = frozenset({"observe", "review"})

# 支援方式（作業ビューとは独立。Hybrid は新規選択肢に含めない）
ASSISTANCE_MODE_IDS: tuple[str, ...] = ("manual", "rule_based", "ai_assisted")

# 旧実行モード（一括置換しない。移行プレビュー・出自保持・切り戻し対象）
LEGACY_EXECUTION_MODES: tuple[str, ...] = ("normal", "agent", "hybrid")

# メモリ内ストアと入力バリデーションの上限（無制限増加・異常値による 500 を防止）
MAX_ASSESSMENTS_PER_PRINCIPAL = 64
MAX_TOTAL_SCOPES = 256
MAX_SELECTION_KEYS = 32
MAX_FILTER_KEYS = 32
MAX_FIELD_JSON_BYTES = 8192
MAX_SCROLL_TOP = 10_000_000
MAX_LATE_RESULTS_PER_ORIGIN = 100
MAX_LATE_RESULT_BUCKETS = 128
MAX_CONFIRMATION_TOKENS_PER_SCOPE = 16
CONFIRMATION_TOKEN_TTL_SECONDS = 300.0

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SECRET_KEY_RE = re.compile(
    r"(?:auth_pass|_pass\b|password|passwd|pwd|secret|token|cookie|authorization|api[_-]?key|"
    r"credential|bearer|private[_-]?key|totp|csrf|xsrf|session[_-]?id)",
    re.IGNORECASE,
)

WORK_VIEWS: dict[str, dict[str, Any]] = {
    "observe": {
        "id": "observe",
        "label": "観測",
        "short_label": "観測",
        "description": "受動取得した情報を整理する。対象への追加通信なし。",
        "zero_target_tx": True,
        "allows_target_network": False,
        "allows_active_scan": False,
        "requires_stop_before_enter": True,
        "permission_ceiling": ExecutionProfile.ADVISOR.value,
        "primary_route": "traffic",
        "linked_views": [
            {"id": "traffic", "label": "Traffic（通信履歴）", "hash": "#/traffic"},
            {"id": "knowledge", "label": "Knowledge ビュー", "hash": "#/crawl?mode=knowledge"},
            {"id": "findings", "label": "受動検出 / Findings", "hash": "#/findings"},
            {"id": "portal", "label": "概要・受動状態", "hash": "#/portal"},
        ],
    },
    "explore": {
        "id": "explore",
        "label": "探索",
        "short_label": "探索",
        "description": "既存の許可範囲で構造を確認する。検査は始めない。",
        "zero_target_tx": False,
        "allows_target_network": True,
        "allows_active_scan": False,
        "requires_stop_before_enter": False,
        "permission_ceiling": ExecutionProfile.EXPLORATION_ONLY.value,
        "primary_route": "crawl",
        "linked_views": [
            {"id": "crawl", "label": "Crawl グラフ", "hash": "#/crawl?mode=graph"},
            {"id": "knowledge", "label": "Knowledge ビュー", "hash": "#/crawl?mode=knowledge"},
            {"id": "tasks", "label": "Task ビュー", "hash": "#/crawl?mode=tasks"},
            {"id": "traffic", "label": "Traffic", "hash": "#/traffic"},
            {"id": "advisor-cards", "label": "Advisor カード", "hash": "#/crawl?mode=knowledge"},
        ],
    },
    "inspect": {
        "id": "inspect",
        "label": "検査",
        "short_label": "検査",
        "description": "設定と結果の管理。開始は既存の明示操作と権限確認を通す。",
        "zero_target_tx": False,
        "allows_target_network": True,
        "allows_active_scan": True,
        "requires_stop_before_enter": False,
        "permission_ceiling": ExecutionProfile.NORMAL.value,
        "primary_route": "setup",
        "linked_views": [
            {"id": "setup", "label": "Scan Setup", "hash": "#/setup"},
            {"id": "monitor", "label": "Monitor", "hash": "#/monitor"},
            {"id": "findings", "label": "Findings", "hash": "#/findings"},
            {"id": "traffic", "label": "Traffic", "hash": "#/traffic"},
        ],
    },
    "review": {
        "id": "review",
        "label": "レビュー",
        "short_label": "レビュー",
        "description": "保存済みの証跡と結果を照合する。対象への追加通信なし。",
        "zero_target_tx": True,
        "allows_target_network": False,
        "allows_active_scan": False,
        "requires_stop_before_enter": True,
        "permission_ceiling": ExecutionProfile.ADVISOR.value,
        "primary_route": "findings",
        "linked_views": [
            {"id": "findings", "label": "Findings", "hash": "#/findings"},
            {"id": "advisor-cards", "label": "Advisor カード", "hash": "#/crawl?mode=knowledge"},
            {"id": "traffic", "label": "Traffic", "hash": "#/traffic"},
            {"id": "crawl", "label": "Crawl / サイトマップ", "hash": "#/crawl?mode=explorer"},
            {"id": "context-chat", "label": "コンテキストチャット", "action": "open_copilot"},
        ],
    },
}

ASSISTANCE_MODES: dict[str, dict[str, Any]] = {
    "manual": {
        "id": "manual",
        "label": "手動",
        "description": "人の操作のみで整理・探索確認・設定・照合を行う（LLM 不要）。",
        "requires_llm": False,
        "adds_permissions": False,
    },
    "rule_based": {
        "id": "rule_based",
        "label": "ルールベース",
        "description": "決定論ルール・既定スキャナ・ヒューリスティックで支援する（LLM 不要）。",
        "requires_llm": False,
        "adds_permissions": False,
    },
    "ai_assisted": {
        "id": "ai_assisted",
        "label": "AI 支援",
        "description": "LLM による補助を行う。外部送信同意・機密最小化・予算は別判定。",
        "requires_llm": True,
        "adds_permissions": False,
    },
}

COPILOT_CONTRACT: dict[str, Any] = {
    "available_views": list(WORK_VIEW_IDS),
    "optional": True,
    "read_only": True,
    "zero_target_tx": True,
    "tool_execution": False,
    "basic_ops_without_llm": True,
    "status_label": "読取専用・任意",
    "summary": "全ビューで利用可能な読取専用コパイロット（LLM 無効でも基本操作は継続可能）",
}

DEFAULT_WORKSPACE_CONFIG: dict[str, Any] = {
    "default_view": "observe",
    "default_assistance": "manual",
    "copilot_default_open": False,
    "preserve_legacy_modes": True,
}


def load_workspace_config(raw_config: Mapping[str, Any] | None) -> dict[str, Any]:
    """後方互換規約（dict.get 既定値）に従ってワークスペース表示設定を読む。

    未知キーは無視し、欠落・型不正は安全側の既定値へ倒す。
    """
    if not isinstance(raw_config, Mapping):
        return deepcopy(DEFAULT_WORKSPACE_CONFIG)
    section = raw_config.get("workspace", raw_config)
    if not isinstance(section, Mapping):
        section = {}
    default_view = section.get("default_view", DEFAULT_WORKSPACE_CONFIG["default_view"])
    if default_view not in WORK_VIEW_IDS:
        default_view = DEFAULT_WORKSPACE_CONFIG["default_view"]
    default_assistance = section.get(
        "default_assistance", DEFAULT_WORKSPACE_CONFIG["default_assistance"]
    )
    if default_assistance not in ASSISTANCE_MODE_IDS:
        default_assistance = DEFAULT_WORKSPACE_CONFIG["default_assistance"]
    copilot_open = section.get(
        "copilot_default_open", DEFAULT_WORKSPACE_CONFIG["copilot_default_open"]
    )
    preserve_legacy = section.get(
        "preserve_legacy_modes", DEFAULT_WORKSPACE_CONFIG["preserve_legacy_modes"]
    )
    return {
        "default_view": default_view,
        "default_assistance": default_assistance,
        "copilot_default_open": bool(copilot_open) if isinstance(copilot_open, bool) else False,
        "preserve_legacy_modes": bool(preserve_legacy) if isinstance(preserve_legacy, bool) else True,
    }


def is_privilege_downgrade(
    from_profile: ExecutionProfile | str,
    to_profile: ExecutionProfile | str,
) -> bool:
    """to_profile が from_profile 以下の権限（ダウングレードまたは同等）かを判定する。

    権限を狭める遷移（例: normal/agent/hybrid -> exploration_only/advisor,
    exploration_only -> advisor）はフラグや確認で妨げず常に許可するための純粋判定。
    """
    src = PERMISSION_MATRIX[parse_execution_profile(from_profile)]
    dst = PERMISSION_MATRIX[parse_execution_profile(to_profile)]
    if src.profile == dst.profile:
        return True
    if dst.allow_approved_navigation and not src.allow_approved_navigation:
        return False
    if dst.allow_read_only_network and not src.allow_read_only_network:
        return False
    if dst.allow_state_changing_network and not src.allow_state_changing_network:
        return False
    if dst.allow_llm_active_scanner and not src.allow_llm_active_scanner:
        return False
    if dst.allow_human_active_scanner and not src.allow_human_active_scanner:
        return False
    if not dst.allowed_http_methods.issubset(src.allowed_http_methods):
        return False
    return True


def evaluate_llm_governance(
    llm_cfg: Mapping[str, Any] | None = None,
    *,
    budget_remaining: int | None = None,
) -> dict[str, Any]:
    """外部送信同意・機密最小化・予算をワークスペースとは独立に判定する。"""
    cfg = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    provider = str(cfg.get("provider", "none") or "none").strip().lower()
    send_policy = str(cfg.get("llm_send_policy", "local_only") or "local_only").strip().lower()
    allow_external = bool(cfg.get("allow_external_llm", False))
    raw_allowed = cfg.get("allowed_llm_endpoints", ())
    allowed_endpoints = tuple(
        str(x).strip() for x in (raw_allowed or ()) if isinstance(x, str) and str(x).strip()
    )
    base_url = str(cfg.get("openai_base_url", "") or "").strip() if provider == "openai_compatible" else ""
    ollama_url = str(cfg.get("ollama_url", "http://localhost:11434") or "http://localhost:11434").strip()

    llm_enabled = provider != "none"
    if not llm_enabled:
        egress_allowed = False
        egress_reason = "LLM プロバイダーが無効（none）です。手動・ルールベースの基本操作は引き続き利用できます。"
        egress_code = "llm_disabled"
        is_external = False
        destination = ""
    else:
        policy = LLMPrivacyPolicy(
            send_policy=send_policy if send_policy in ("disabled", "local_only", "external_explicit") else "local_only",
            allow_external_llm=allow_external,
            allowed_endpoints=allowed_endpoints,
        )
        endpoint = resolve_provider_endpoint(
            provider,
            openai_base_url=base_url,
            ollama_url=ollama_url,
        )
        decision = evaluate_egress_policy(
            policy,
            provider=provider,
            endpoint=endpoint,
        )
        egress_allowed = decision.allowed
        egress_reason = decision.reason
        egress_code = "allowed" if decision.allowed else "policy_blocked"
        is_external = decision.is_external
        destination = decision.destination

    budget_ok = budget_remaining is None or (isinstance(budget_remaining, int) and budget_remaining > 0)
    budget_state = "ok" if budget_ok else "exhausted"
    if budget_remaining is None:
        budget_note = "予算上限: 実行時境界（llm_runtime / BoundaryBudget）で個別管理"
    elif budget_ok:
        budget_note = f"残予算: {budget_remaining}"
    else:
        budget_note = "LLM / 探索予算の上限に達しています"

    return {
        "llm_enabled": llm_enabled,
        "provider": provider,
        "send_policy": send_policy,
        "allow_external_llm": allow_external,
        "is_external_destination": is_external,
        "destination": destination,
        "external_consent_allowed": egress_allowed,
        "external_consent_code": egress_code,
        "external_consent_reason": egress_reason,
        "secret_minimization": {
            "enforced": True,
            "boundary": "wscan.llm_privacy",
            "note": "資格情報・Cookie・トークン・PII は送信前に参照 ID 化または遮断",
        },
        "budget": {
            "ok": budget_ok,
            "state": budget_state,
            "remaining": budget_remaining,
            "note": budget_note,
        },
    }


def evaluate_assistance_combinations(
    *,
    llm_cfg: Mapping[str, Any] | None = None,
    exploration_only_enabled: bool = False,
    budget_remaining: int | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """作業ビュー × 支援方式の許可マトリクスを返す。不可の組み合わせには理由を付与。"""
    gov = evaluate_llm_governance(llm_cfg, budget_remaining=budget_remaining)

    def _ai_block_reason() -> tuple[str, str]:
        if not gov["llm_enabled"]:
            return (
                "llm_disabled",
                "LLM が無効のため AI 支援は利用できません（手動・ルールベースは利用可能）。",
            )
        if not gov["external_consent_allowed"]:
            return (
                "external_consent_required",
                f"LLM 送信ポリシーにより利用不可: {gov['external_consent_reason']}",
            )
        if not gov["budget"]["ok"]:
            return ("budget_exhausted", gov["budget"]["note"])
        return ("", "")

    matrix: dict[str, dict[str, dict[str, Any]]] = {}
    for view_id in WORK_VIEW_IDS:
        view = WORK_VIEWS[view_id]
        ceiling = view["permission_ceiling"]
        matrix[view_id] = {}
        for assist_id in ASSISTANCE_MODE_IDS:
            if assist_id in ("manual", "rule_based"):
                matrix[view_id][assist_id] = {
                    "allowed": True,
                    "reason_code": "",
                    "reason": "",
                    "permission_ceiling": ceiling,
                    "requires_explicit_confirmation": False,
                }
                continue

            block_code, block_reason = _ai_block_reason()
            if block_code:
                matrix[view_id][assist_id] = {
                    "allowed": False,
                    "reason_code": block_code,
                    "reason": block_reason,
                    "permission_ceiling": ceiling,
                    "requires_explicit_confirmation": False,
                }
            elif view_id == "explore" and not exploration_only_enabled:
                matrix[view_id][assist_id] = {
                    "allowed": False,
                    "reason_code": DenialReason.FEATURE_DISABLED.value,
                    "reason": (
                        "探索ビューでの AI 支援には探索専用プロファイル権限境界"
                        "（features.exploration_only_profile）の有効化が必要です。"
                    ),
                    "permission_ceiling": ceiling,
                    "requires_explicit_confirmation": False,
                }
            elif view_id in PASSIVE_WORK_VIEWS:
                matrix[view_id][assist_id] = {
                    "allowed": True,
                    "reason_code": "",
                    "reason": "取得済み証跡のみの読取専用 AI 支援（対象への追加通信なし）。",
                    "permission_ceiling": ExecutionProfile.ADVISOR.value,
                    "requires_explicit_confirmation": False,
                }
            elif view_id == "explore":
                matrix[view_id][assist_id] = {
                    "allowed": True,
                    "reason_code": "",
                    "reason": "探索専用プロファイル境界内での AI 補助（能動スキャナ・状態変更不可）。",
                    "permission_ceiling": ExecutionProfile.EXPLORATION_ONLY.value,
                    "requires_explicit_confirmation": False,
                }
            else:
                matrix[view_id][assist_id] = {
                    "allowed": True,
                    "reason_code": "",
                    "reason": "検査設定・結果解析の AI 補助。実行開始や自律 Agent 化は既存の明示操作と権限確認が必要。",
                    "permission_ceiling": ExecutionProfile.NORMAL.value,
                    "requires_explicit_confirmation": True,
                }
    return matrix


def combine_permissions_non_additive(
    work_view: str,
    assistance_mode: str,
    *,
    granted_profile: ExecutionProfile | str = ExecutionProfile.ADVISOR,
) -> dict[str, Any]:
    """作業ビュー・支援方式・現在付与済みプロファイルの権限を非加算（交差）で算出する。

    どの組み合わせでも権限は合算（拡大）されず、最も狭い境界に従う。
    """
    if work_view not in WORK_VIEWS:
        raise ValueError(f"unsupported work_view: {work_view!r}")
    if assistance_mode not in ASSISTANCE_MODES:
        raise ValueError(f"unsupported assistance_mode: {assistance_mode!r}")

    view_ceiling = PERMISSION_MATRIX[parse_execution_profile(WORK_VIEWS[work_view]["permission_ceiling"])]
    granted = PERMISSION_MATRIX[parse_execution_profile(granted_profile)]

    effective_read_only_network = view_ceiling.allow_read_only_network and granted.allow_read_only_network
    effective_state_changing = (
        view_ceiling.allow_state_changing_network and granted.allow_state_changing_network
    )
    effective_llm_active = view_ceiling.allow_llm_active_scanner and granted.allow_llm_active_scanner
    effective_human_active = (
        WORK_VIEWS[work_view]["allows_active_scan"]
        and view_ceiling.allow_human_active_scanner
        and granted.allow_human_active_scanner
    )
    effective_methods = view_ceiling.allowed_http_methods & granted.allowed_http_methods
    effective_actions = view_ceiling.allowed_agent_actions & granted.allowed_agent_actions

    return {
        "work_view": work_view,
        "assistance_mode": assistance_mode,
        "granted_profile": granted.profile.value,
        "view_ceiling_profile": view_ceiling.profile.value,
        "permissions_summed": False,
        "allow_observation": view_ceiling.allow_observation and granted.allow_observation,
        "allow_approved_navigation": (
            view_ceiling.allow_approved_navigation and granted.allow_approved_navigation
        ),
        "allow_read_only_network": effective_read_only_network,
        "allow_state_changing_network": effective_state_changing,
        "allow_llm_active_scanner": effective_llm_active,
        "allow_human_active_scanner": effective_human_active,
        "allow_arbitrary_request": False,
        "allow_arbitrary_command": False,
        "allowed_http_methods": sorted(effective_methods),
        "allowed_agent_actions": sorted(effective_actions),
    }


@dataclass(frozen=True)
class TransitionEvaluation:
    """作業ビュー / 支援方式 / 権限変更の遷移評価結果。"""

    status: str  # "allowed" | "held" | "rejected"
    transitioned: bool
    from_view: str
    to_view: str
    effective_view: str
    from_assistance: str
    to_assistance: str
    effective_assistance: str
    reason_code: str = ""
    reason: str = ""
    requires_stop: bool = False
    requires_confirmation: bool = False
    confirmation_scope: str = ""
    confirmation_impact: str = ""
    communication_stopped: bool = False
    auto_resume: bool = False
    side_effects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "transitioned": self.transitioned,
            "from_view": self.from_view,
            "to_view": self.to_view,
            "effective_view": self.effective_view,
            "from_assistance": self.from_assistance,
            "to_assistance": self.to_assistance,
            "effective_assistance": self.effective_assistance,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "requires_stop": self.requires_stop,
            "requires_confirmation": self.requires_confirmation,
            "confirmation_scope": self.confirmation_scope,
            "confirmation_impact": self.confirmation_impact,
            "communication_stopped": self.communication_stopped,
            "auto_resume": self.auto_resume,
            "side_effects": list(self.side_effects),
        }


def evaluate_view_transition(
    *,
    from_view: str,
    to_view: str,
    from_assistance: str = "manual",
    to_assistance: str | None = None,
    active_communication: bool | str = False,
    pending_jobs_count: int | None = 0,
    stop_confirmed: bool = False,
    stop_error: str = "",
    requested_profile_change: str | None = None,
    current_profile: str = ExecutionProfile.ADVISOR.value,
    user_confirmed_permission: bool = False,
    scope_policy: ScopePolicy | None = None,
    llm_cfg: Mapping[str, Any] | None = None,
    exploration_only_enabled: bool = False,
    budget_remaining: int | None = None,
) -> TransitionEvaluation:
    """ビュー遷移・支援方式切替・権限変更要求をサーバー側で評価する（純粋関数）。

    - ビューを移るだけでは開始・再開・再送・権限変更のどれも起こらない（side_effects == ()）。
    - 通信中・待機処理残存・状態不明のまま観測/レビューへ移るときは停止確認まで保留する。
    - 戻っても自動再開しない（auto_resume は常に False）。
    - 権限を下げる変更（ダウングレード）はフラグ有無に関わらず常に許可する。
    - 権限を上げる変更には範囲と影響の明示確認（API 層ではサーバー発行 nonce 検証）と
      サーバー側スコープ＋PermissionBoundary の再検証を要求する。拒否時は元状態を保つ。
    """
    cur_view = from_view if from_view in WORK_VIEW_IDS else "observe"
    cur_assist = from_assistance if from_assistance in ASSISTANCE_MODE_IDS else "manual"
    next_assist = cur_assist if to_assistance is None else to_assistance

    if to_view not in WORK_VIEW_IDS:
        return TransitionEvaluation(
            status="rejected",
            transitioned=False,
            from_view=cur_view,
            to_view=str(to_view),
            effective_view=cur_view,
            from_assistance=cur_assist,
            to_assistance=str(next_assist),
            effective_assistance=cur_assist,
            reason_code="unsupported_work_view",
            reason="未対応の作業ビューが指定されました。許可されたビューを再選択してください。",
            auto_resume=False,
        )

    if next_assist not in ASSISTANCE_MODE_IDS:
        return TransitionEvaluation(
            status="rejected",
            transitioned=False,
            from_view=cur_view,
            to_view=to_view,
            effective_view=cur_view,
            from_assistance=cur_assist,
            to_assistance=str(next_assist),
            effective_assistance=cur_assist,
            reason_code="unsupported_assistance_mode",
            reason="未対応の支援方式です（Hybrid は独立選択肢ではありません）。許可された支援方式を再選択してください。",
            auto_resume=False,
        )

    # 1. 支援方式の組み合わせチェック（不可なら元状態を保持して拒否）
    matrix = evaluate_assistance_combinations(
        llm_cfg=llm_cfg,
        exploration_only_enabled=exploration_only_enabled,
        budget_remaining=budget_remaining,
    )
    combo = matrix[to_view][next_assist]
    if not combo["allowed"]:
        return TransitionEvaluation(
            status="rejected",
            transitioned=False,
            from_view=cur_view,
            to_view=to_view,
            effective_view=cur_view,
            from_assistance=cur_assist,
            to_assistance=next_assist,
            effective_assistance=cur_assist,
            reason_code=combo["reason_code"] or "combination_not_allowed",
            reason=combo["reason"] or "指定された作業ビューと支援方式の組み合わせは利用できません。",
            auto_resume=False,
        )

    # 2. 受動ビュー（観測・レビュー）への切替時: 通信停止＋待機処理ゼロの確認必須
    comm_stopped = False
    if to_view in PASSIVE_WORK_VIEWS:
        if stop_error:
            return TransitionEvaluation(
                status="held",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code="stop_failed",
                reason=f"通信停止を確認できなかったため切替を保留しました: {stop_error}",
                requires_stop=True,
                auto_resume=False,
            )
        if active_communication == "unknown" or pending_jobs_count is None:
            return TransitionEvaluation(
                status="held",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code="stop_status_unknown",
                reason="通信状態または待機中ジョブの状態が不明なため、安全側に切替を保留しました。",
                requires_stop=True,
                auto_resume=False,
            )
        has_active_or_pending = bool(active_communication) or int(pending_jobs_count) > 0
        if has_active_or_pending:
            return TransitionEvaluation(
                status="held",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code="stop_required",
                reason=(
                    "通信中または待機中の処理が残っているため、停止と完了確認が終わるまで"
                    f"「{WORK_VIEWS[to_view]['label']}」への切替を保留します。"
                ),
                requires_stop=True,
                auto_resume=False,
            )
        if stop_confirmed:
            comm_stopped = True

    # 3. 権限変更要求がある場合の処理
    if requested_profile_change is not None and requested_profile_change != current_profile:
        try:
            target_prof = parse_execution_profile(requested_profile_change)
            cur_prof = parse_execution_profile(current_profile, default=ExecutionProfile.ADVISOR)
        except ValueError:
            return TransitionEvaluation(
                status="rejected",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code=DenialReason.INVALID_PROFILE.value,
                reason=denial_message(DenialReason.INVALID_PROFILE),
                auto_resume=False,
            )

        # 権限を下げる（ダウングレード）遷移は常に許可する（フラグや確認で妨げない）
        if is_privilege_downgrade(cur_prof, target_prof):
            return TransitionEvaluation(
                status="allowed",
                transitioned=True,
                from_view=cur_view,
                to_view=to_view,
                effective_view=to_view,
                from_assistance=cur_assist,
                to_assistance=next_assist,
                effective_assistance=next_assist,
                communication_stopped=comm_stopped,
                auto_resume=False,
                side_effects=(),
            )

        target_perms = PERMISSION_MATRIX[target_prof]
        scope_desc = (
            f"プロファイル変更: {cur_prof.value} → {target_prof.value} "
            f"（ビュー: {WORK_VIEWS[to_view]['label']} / 支援: {ASSISTANCE_MODES[next_assist]['label']}）"
        )
        impact_parts = []
        if target_perms.allow_read_only_network:
            impact_parts.append("許可済みスコープへの読取通信を許可")
        if target_perms.allow_state_changing_network:
            impact_parts.append("状態変更を伴うリクエストの可能性あり")
        if target_perms.allow_llm_active_scanner:
            impact_parts.append("LLM による能動スキャナ連携を許可")
        if not impact_parts:
            impact_parts.append("ローカル証跡参照のみ（対象通信なし）")
        impact_desc = "・".join(impact_parts)

        # 昇格前にサーバー側の前提条件（フラグ・スコープ）を検証（不可なら確認トークン発行前でも拒否）
        if target_perms.requires_feature_flag and not exploration_only_enabled:
            return TransitionEvaluation(
                status="rejected",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code=DenialReason.FEATURE_DISABLED.value,
                reason=denial_message(DenialReason.FEATURE_DISABLED),
                auto_resume=False,
            )
        if target_perms.allow_read_only_network and (scope_policy is None or not scope_policy.is_configured):
            return TransitionEvaluation(
                status="rejected",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code=DenialReason.UNCONFIGURED_SCOPE.value,
                reason=denial_message(DenialReason.UNCONFIGURED_SCOPE),
                auto_resume=False,
            )

        if not user_confirmed_permission:
            return TransitionEvaluation(
                status="rejected",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code="permission_confirmation_required",
                reason="権限変更には範囲と影響の明示確認が必要です。元の状態を維持しました。",
                requires_confirmation=True,
                confirmation_scope=scope_desc,
                confirmation_impact=impact_desc,
                auto_resume=False,
            )

        # 確認後のサーバー側 PermissionBoundary 再検証
        boundary = PermissionBoundary(
            target_prof,
            scope_policy=scope_policy,
            feature_enabled=exploration_only_enabled,
        )
        launch_decision = boundary.check_launch()
        if not launch_decision.allowed:
            return TransitionEvaluation(
                status="rejected",
                transitioned=False,
                from_view=cur_view,
                to_view=to_view,
                effective_view=cur_view,
                from_assistance=cur_assist,
                to_assistance=cur_assist,
                effective_assistance=cur_assist,
                reason_code=launch_decision.reason_code or DenialReason.BOUNDARY_ERROR.value,
                reason=launch_decision.message or denial_message(DenialReason.BOUNDARY_ERROR),
                auto_resume=False,
            )

    return TransitionEvaluation(
        status="allowed",
        transitioned=True,
        from_view=cur_view,
        to_view=to_view,
        effective_view=to_view,
        from_assistance=cur_assist,
        to_assistance=next_assist,
        effective_assistance=next_assist,
        communication_stopped=comm_stopped,
        auto_resume=False,
        side_effects=(),
    )


def _assert_finite_json_value(value: Any, *, depth: int = 0) -> None:
    if depth > 6:
        raise ValueError("nested payload too deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite float is not allowed")
    if isinstance(value, Mapping):
        for v in value.values():
            _assert_finite_json_value(v, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_finite_json_value(item, depth=depth + 1)


def redact_workspace_state(value: Any, *, _key: str = "") -> Any:
    """ワークスペース保持状態から機密キー値を除去する（選択・下書き・フィルタ保存用）。"""
    if _key and _SECRET_KEY_RE.search(_key):
        return "[redacted]"
    if isinstance(value, Mapping):
        return {
            str(k): redact_workspace_state(v, _key=str(k))
            for k, v in value.items()
            if not _SECRET_KEY_RE.search(str(k))
        }
    if isinstance(value, (list, tuple)):
        return [redact_workspace_state(item) for item in value]
    if isinstance(value, str):
        masked = re.sub(r"\b(https?://)[^\s/?#@]+(?::[^\s/?#@]*)?@", r"\1<redacted>@", value, flags=re.IGNORECASE)
        masked = re.sub(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", r"\1 <redacted>", masked, flags=re.IGNORECASE)
        return masked
    return value


def principal_digest(auth_token: str | None) -> str:
    """認証主体を安全なハッシュ識別子へ正規化する（生トークンは保持・返却しない）。"""
    token = str(auth_token or "").strip()
    if not token:
        return "local-unauthenticated"
    return "principal-" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def safe_assessment_id(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "default"
    if not _SAFE_ID_RE.match(text) or ".." in text:
        raise ValueError("invalid assessment_id")
    return text


def bind_late_result(
    *,
    result_scan_id: str,
    result_run_id: str = "",
    result_assessment_id: str | None = None,
    result_principal: str = "local-unauthenticated",
    active_scan_id: str = "",
    active_run_id: str = "",
    active_assessment_id: str = "default",
    active_principal: str = "local-unauthenticated",
) -> dict[str, Any]:
    """遅れて届いた結果を常に元の実行に紐づけ、別 Assessment / 別認証主体への混入を防ぐ。

    result_assessment_id がサーバー側で解決不能（None または空）のときは他 Assessment へ
    フォールバック格納せず、未紐づけ（assessment_bound=False）として隔離する。
    """
    resolved_aid = str(result_assessment_id).strip() if isinstance(result_assessment_id, str) and result_assessment_id.strip() else None
    same_principal = str(result_principal) == str(active_principal)
    assessment_bound = resolved_aid is not None
    same_assessment = assessment_bound and resolved_aid == str(active_assessment_id)
    same_scan = bool(result_scan_id) and str(result_scan_id) == str(active_scan_id)
    same_run = (not result_run_id or not active_run_id) or (str(result_run_id) == str(active_run_id))

    visible_in_current = same_principal and same_assessment and same_scan and same_run
    if not same_principal:
        reason = "different_principal"
    elif not assessment_bound:
        reason = "assessment_unresolved"
    elif not same_assessment:
        reason = "different_assessment"
    elif not same_scan or not same_run:
        reason = "different_execution"
    else:
        reason = ""

    return {
        "bound_to_origin": True,
        "assessment_bound": assessment_bound,
        "origin_scan_id": str(result_scan_id or ""),
        "origin_run_id": str(result_run_id or ""),
        "origin_assessment_id": resolved_aid,
        "origin_principal": str(result_principal or "local-unauthenticated"),
        "display_in_current_view": visible_in_current,
        "isolated_reason": reason,
    }


def preview_legacy_migration(
    raw_config: Mapping[str, Any] | None,
    *,
    original_source_ref: str = "",
) -> dict[str, Any]:
    """旧 Normal / Agent / Hybrid 設定の非破壊移行プレビューと切り戻し情報を返す。

    - 入力 dict は一切変更しない（旧データを上書きしない）。
    - 表示状態（work_view / assistance_mode）と実行設定（execution_mode / provenance）を分離する。
    - rollback_available は変更されない元ソース参照（original_source_ref）が存在する場合のみ True。
    - 未対応のモード・値が含まれる場合は executable=False, requires_reselection=True とし実行させない。
    """
    source_ref = str(original_source_ref or "").strip()
    has_original_ref = bool(source_ref)

    if not isinstance(raw_config, Mapping):
        return {
            "executable": False,
            "requires_reselection": True,
            "unsupported_values": ["config"],
            "reason": "設定オブジェクトが不正なため移行プレビューを生成できません。再選択してください。",
            "overwrites_legacy": False,
            "rollback_available": False,
            "original_source_ref": "",
            "rollback_snapshot": {},
        }

    # プレビュー応答に出る設定の写し。表示専用で、移行の適用は元の設定を使う。
    original_snapshot = redact_workspace_state(redact_nested_config_urls(deepcopy(dict(raw_config))))

    raw_mode = raw_config.get("mode")
    if raw_mode is None:
        if raw_config.get("hybrid_mode"):
            raw_mode = "hybrid"
        elif raw_config.get("agent_mode"):
            raw_mode = "agent"
        else:
            raw_mode = "normal"

    mode_str = str(raw_mode).strip().lower()
    unsupported: list[str] = []

    raw_view = raw_config.get("work_view")
    if raw_view is not None and str(raw_view).strip().lower() not in WORK_VIEW_IDS:
        unsupported.append(f"work_view={raw_view}")

    raw_assist = raw_config.get("assistance_mode")
    if raw_assist is not None and str(raw_assist).strip().lower() not in ASSISTANCE_MODE_IDS:
        unsupported.append(f"assistance_mode={raw_assist}")

    if mode_str not in LEGACY_EXECUTION_MODES:
        unsupported.append(f"mode={raw_mode}")

    if unsupported:
        return {
            "executable": False,
            "requires_reselection": True,
            "unsupported_values": unsupported,
            "reason": (
                "未対応の設定値が含まれているため自動実行せず停止しました: "
                + ", ".join(unsupported)
                + "。対応する作業ビュー・支援方式・実行モードを再選択してください。"
            ),
            "legacy_mode": mode_str,
            "provenance_preserved": True,
            "overwrites_legacy": False,
            "rollback_available": has_original_ref,
            "original_source_ref": source_ref,
            "rollback_snapshot": original_snapshot,
            "display_state": None,
            "execution_config_preserved": original_snapshot,
        }

    toggles = raw_config.get("toggles") if isinstance(raw_config.get("toggles"), Mapping) else {}
    llm_provider = str(raw_config.get("llm", "ollama") or "none").strip().lower()

    if mode_str == "normal":
        uses_ai = llm_provider != "none" and bool(
            toggles.get("use_planner", True) or toggles.get("enable_ai_analysis", True)
        )
        mapped_view = "inspect"
        mapped_assist = "ai_assisted" if uses_ai else "rule_based"
        notes = [
            "旧 Normal 設定の実行モード（mode='normal'）と結果の出自（scanner）をそのまま保持します。",
            "表示状態のみ「検査」ビュー＋"
            + ("「AI 支援」" if uses_ai else "「ルールベース」")
            + "として案内します。",
        ]
    elif mode_str == "agent":
        mapped_view = "inspect"
        mapped_assist = "ai_assisted"
        notes = [
            "旧 Agent 設定の実行モード（mode='agent'）と履歴・結果の出自（agent）をそのまま保持します。",
            "表示状態は「検査」ビュー＋「AI 支援」に対応付けられます。実行には既存の明示開始操作が必要です。",
        ]
    else:
        mapped_view = "explore"
        mapped_assist = "ai_assisted"
        notes = [
            "Hybrid は独立した新規支援方式の選択肢から外されました。",
            "既存の Hybrid 設定・履歴・結果の出自（hybrid: Phase 1 偵察＋Phase 2 決定論検査）は上書きせず保持します。",
            "新しい共通ワークスペースでは「探索」ビューで構造確認した後、「検査」ビューから明示的に決定論スキャンを実行する構成に対応します。",
            "表示状態の適用後も元の実行設定は変更されず、ロールバックで元の表示状態へ戻せます。"
            if has_original_ref
            else "保存済み参照がないアドホック入力のため、プレビュー専用（ロールバック対象なし）です。",
        ]

    return {
        "executable": True,
        "requires_reselection": False,
        "unsupported_values": [],
        "legacy_mode": mode_str,
        "provenance_preserved": True,
        "provenance_label": {
            "normal": "通常スキャン（scanner）",
            "agent": "Agent 自律探索（agent）",
            "hybrid": "Hybrid（偵察＋決定論併記）",
        }[mode_str],
        "overwrites_legacy": False,
        "rollback_available": has_original_ref,
        "original_source_ref": source_ref,
        "rollback_snapshot": original_snapshot,
        "display_state": {
            "work_view": mapped_view,
            "assistance_mode": mapped_assist,
        },
        "execution_config_preserved": {
            "mode": mode_str,
            "separate_from_display_state": True,
            "original_source_ref": source_ref,
        },
        "notes": notes,
    }


def build_workspace_descriptor(
    *,
    llm_cfg: Mapping[str, Any] | None = None,
    exploration_only_enabled: bool = False,
    budget_remaining: int | None = None,
) -> dict[str, Any]:
    """UI レジストリ・API 共通の読取専用ワークスペース宣言を構築する。"""
    return {
        "model_version": WORKSPACE_MODEL_VERSION,
        "work_views": [deepcopy(WORK_VIEWS[vid]) for vid in WORK_VIEW_IDS],
        "assistance_modes": [deepcopy(ASSISTANCE_MODES[aid]) for aid in ASSISTANCE_MODE_IDS],
        "hybrid_removed_as_new_choice": True,
        "legacy_modes_preserved": list(LEGACY_EXECUTION_MODES),
        "combinations": evaluate_assistance_combinations(
            llm_cfg=llm_cfg,
            exploration_only_enabled=exploration_only_enabled,
            budget_remaining=budget_remaining,
        ),
        "copilot": deepcopy(COPILOT_CONTRACT),
        "llm_governance": evaluate_llm_governance(
            llm_cfg=llm_cfg,
            budget_remaining=budget_remaining,
        ),
        "permissions_summed": False,
    }


class AssessmentWorkspaceStore:
    """(principal_digest, assessment_id) 単位で隔離された上限付きメモリ内状態ストア。

    - 同一 Assessment 内では作業ビューを往来しても選択・フィルタ・スクロール・共有ノートを復元する。
    - 別 Assessment または別認証主体には選択・機密・下書き・権限許可を一切持ち越さない。
    - 権限昇格用の確認トークン（nonce）を発行・単回消費し、クライアント boolean 偽装を防ぐ。
    - 移行適用と実ロールバック（元の表示状態への復帰＋不変の元ソース参照）を保持する。
    - 遅れて届いた結果は元の実行（origin_scan_id / origin_run_id）に紐づけて記録する。
    """

    def __init__(self, *, defaults: Mapping[str, Any] | None = None) -> None:
        self._lock = threading.Lock()
        self._defaults = load_workspace_config({"workspace": defaults} if isinstance(defaults, Mapping) else None)
        self._scopes: dict[tuple[str, str], dict[str, Any]] = {}
        self._late_results: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        self._unbound_late_results: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def _evict_scopes_if_needed_locked(self, principal: str) -> None:
        principal_keys = [k for k in self._scopes if k[0] == principal]
        while len(principal_keys) >= MAX_ASSESSMENTS_PER_PRINCIPAL:
            oldest = min(principal_keys, key=lambda k: self._scopes[k]["updated_at"])
            self._scopes.pop(oldest, None)
            principal_keys.remove(oldest)
        while len(self._scopes) >= MAX_TOTAL_SCOPES:
            oldest = min(self._scopes.keys(), key=lambda k: self._scopes[k]["updated_at"])
            self._scopes.pop(oldest, None)

    def _scope_bucket_locked(self, principal: str, assessment_id: str) -> dict[str, Any]:
        safe_aid = safe_assessment_id(assessment_id)
        key = (principal, safe_aid)
        bucket = self._scopes.get(key)
        if bucket is None:
            self._evict_scopes_if_needed_locked(principal)
            bucket = {
                "principal": principal,
                "assessment_id": safe_aid,
                "current_view": self._defaults["default_view"],
                "current_assistance": self._defaults["default_assistance"],
                "current_profile": ExecutionProfile.ADVISOR.value,
                "views": {},
                "shared_notes": "",
                "permission_grants": [],
                "_pending_tokens": {},
                "migration_rollback": None,
                "updated_at": time.time(),
            }
            self._scopes[key] = bucket
        return bucket

    @staticmethod
    def _public_bucket(bucket: Mapping[str, Any]) -> dict[str, Any]:
        return deepcopy({k: v for k, v in bucket.items() if not str(k).startswith("_")})

    def get_scope_state(self, principal: str, assessment_id: str) -> dict[str, Any]:
        with self._lock:
            return self._public_bucket(self._scope_bucket_locked(principal, assessment_id))

    @staticmethod
    def _validate_bounded_mapping(raw: Any, *, name: str, max_keys: int) -> dict[str, Any]:
        if raw is None:
            return {}
        if not isinstance(raw, Mapping):
            raise ValueError(f"{name} must be an object")
        if len(raw) > max_keys:
            raise ValueError(f"{name} exceeds maximum key count ({max_keys})")
        _assert_finite_json_value(raw)
        clean = redact_workspace_state(dict(raw))
        encoded = json.dumps(clean, allow_nan=False, ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_FIELD_JSON_BYTES:
            raise ValueError(f"{name} exceeds maximum serialized size")
        return clean

    @staticmethod
    def _validate_scroll_top(raw: Any) -> int:
        if raw is None:
            return 0
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError("scroll_top must be a finite non-negative number")
        if not math.isfinite(raw) or raw < 0 or raw > MAX_SCROLL_TOP:
            raise ValueError("scroll_top must be a finite non-negative number within bounds")
        return int(raw)

    def save_view_state(
        self,
        principal: str,
        assessment_id: str,
        view_id: str,
        state: Mapping[str, Any],
    ) -> dict[str, Any]:
        if view_id not in WORK_VIEW_IDS:
            raise ValueError("invalid view_id")
        if not isinstance(state, Mapping):
            raise ValueError("state must be an object")
        scroll_top = self._validate_scroll_top(state.get("scroll_top", 0))
        selection = self._validate_bounded_mapping(
            state.get("selection"), name="selection", max_keys=MAX_SELECTION_KEYS
        )
        filters = self._validate_bounded_mapping(
            state.get("filters"), name="filters", max_keys=MAX_FILTER_KEYS
        )
        raw_route = state.get("route_hash", "")
        if raw_route is not None and not isinstance(raw_route, str):
            raise ValueError("route_hash must be a string")
        raw_draft = state.get("draft", "")
        if raw_draft is not None and not isinstance(raw_draft, str):
            raise ValueError("draft must be a string")
        clean_route = redact_workspace_state(raw_route or "")[:512]
        clean_draft = redact_workspace_state(raw_draft or "")[:4000]

        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            bucket["views"][view_id] = {
                "route_hash": clean_route,
                "selection": selection,
                "filters": filters,
                "scroll_top": scroll_top,
                "draft": clean_draft,
            }
            # 同一 Assessment 内の共有ノートとしても同期保持（他ビューでも参照・復元可能）
            if "draft" in state or "shared_notes" in state:
                note_src = state.get("shared_notes") if isinstance(state.get("shared_notes"), str) else clean_draft
                bucket["shared_notes"] = redact_workspace_state(note_src)[:4000]
            bucket["updated_at"] = time.time()
            return deepcopy(bucket["views"][view_id])

    def issue_confirmation_token(
        self,
        principal: str,
        assessment_id: str,
        *,
        from_profile: str,
        to_profile: str,
        to_view: str,
        to_assistance: str,
        scope_fingerprint: str,
    ) -> str:
        """サーバー側で特定の権限昇格に厳密バインドした単回確認トークンを発行する。"""
        now = time.time()
        token = secrets.token_urlsafe(24)
        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            tokens: dict[str, dict[str, Any]] = bucket["_pending_tokens"]
            # 期限切れ・上限超過を掃除
            for k in [tk for tk, meta in tokens.items() if meta["expires_at"] <= now]:
                tokens.pop(k, None)
            while len(tokens) >= MAX_CONFIRMATION_TOKENS_PER_SCOPE:
                oldest = min(tokens.keys(), key=lambda tk: tokens[tk]["issued_at"])
                tokens.pop(oldest, None)
            tokens[token] = {
                "from_profile": from_profile,
                "to_profile": to_profile,
                "to_view": to_view,
                "to_assistance": to_assistance,
                "scope_fingerprint": scope_fingerprint,
                "issued_at": now,
                "expires_at": now + CONFIRMATION_TOKEN_TTL_SECONDS,
            }
            bucket["updated_at"] = now
        return token

    def consume_confirmation_token(
        self,
        principal: str,
        assessment_id: str,
        token: str,
        *,
        from_profile: str,
        to_profile: str,
        to_view: str,
        to_assistance: str,
        scope_fingerprint: str,
    ) -> bool:
        """確認トークンが完全一致・期限内・未使用のときだけ消費して True を返す。"""
        if not isinstance(token, str) or not token.strip():
            return False
        now = time.time()
        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            tokens: dict[str, dict[str, Any]] = bucket["_pending_tokens"]
            meta = tokens.get(token)
            if not meta:
                return False
            if meta["expires_at"] <= now:
                tokens.pop(token, None)
                return False
            matched = (
                meta["from_profile"] == from_profile
                and meta["to_profile"] == to_profile
                and meta["to_view"] == to_view
                and meta["to_assistance"] == to_assistance
                and meta["scope_fingerprint"] == scope_fingerprint
            )
            if not matched:
                return False
            tokens.pop(token, None)
            bucket["permission_grants"].append({
                "from_profile": from_profile,
                "to_profile": to_profile,
                "to_view": to_view,
                "to_assistance": to_assistance,
                "scope_fingerprint": scope_fingerprint,
                "confirmed_at": now,
            })
            if len(bucket["permission_grants"]) > 32:
                bucket["permission_grants"] = bucket["permission_grants"][-32:]
            bucket["updated_at"] = now
            return True

    def set_active_mode(
        self,
        principal: str,
        assessment_id: str,
        *,
        work_view: str,
        assistance_mode: str,
        profile: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            bucket["current_view"] = work_view
            bucket["current_assistance"] = assistance_mode
            if profile is not None:
                bucket["current_profile"] = profile
            bucket["updated_at"] = time.time()
            return self._public_bucket(bucket)

    def apply_migration(
        self,
        principal: str,
        assessment_id: str,
        *,
        target_view: str,
        target_assistance: str,
        original_source_ref: str,
        legacy_mode: str,
    ) -> dict[str, Any]:
        """表示状態のみ移行適用し、元の表示状態と不変ソース参照をロールバック用に記録する。"""
        if target_view not in WORK_VIEW_IDS or target_assistance not in ASSISTANCE_MODE_IDS:
            raise ValueError("invalid target display state")
        if not original_source_ref:
            raise ValueError("original_source_ref is required for rollbackable migration")
        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            bucket["migration_rollback"] = {
                "previous_view": bucket["current_view"],
                "previous_assistance": bucket["current_assistance"],
                "original_source_ref": original_source_ref,
                "legacy_mode": legacy_mode,
                "applied_at": time.time(),
            }
            bucket["current_view"] = target_view
            bucket["current_assistance"] = target_assistance
            bucket["updated_at"] = time.time()
            return self._public_bucket(bucket)

    def rollback_migration(self, principal: str, assessment_id: str) -> tuple[bool, dict[str, Any], dict[str, Any] | None]:
        """直前の移行適用を取り消し、元の表示状態へ戻す（元の実行設定ファイルは不変のまま）。"""
        with self._lock:
            bucket = self._scope_bucket_locked(principal, assessment_id)
            record = bucket.get("migration_rollback")
            if not isinstance(record, dict):
                return False, self._public_bucket(bucket), None
            bucket["current_view"] = record["previous_view"]
            bucket["current_assistance"] = record["previous_assistance"]
            bucket["migration_rollback"] = None
            bucket["updated_at"] = time.time()
            return True, self._public_bucket(bucket), deepcopy(record)

    def record_late_result(
        self,
        *,
        result_scan_id: str,
        result_run_id: str,
        result_assessment_id: str | None,
        result_principal: str,
        active_scan_id: str,
        active_run_id: str,
        active_assessment_id: str,
        active_principal: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        binding = bind_late_result(
            result_scan_id=result_scan_id,
            result_run_id=result_run_id,
            result_assessment_id=result_assessment_id,
            result_principal=result_principal,
            active_scan_id=active_scan_id,
            active_run_id=active_run_id,
            active_assessment_id=active_assessment_id,
            active_principal=active_principal,
        )
        clean_payload = redact_workspace_state(dict(payload))
        with self._lock:
            if not binding["assessment_bound"]:
                ub_key = (binding["origin_principal"], binding["origin_scan_id"])
                if ub_key not in self._unbound_late_results and len(self._unbound_late_results) >= MAX_LATE_RESULT_BUCKETS:
                    oldest = next(iter(self._unbound_late_results))
                    self._unbound_late_results.pop(oldest, None)
                ub_entries = self._unbound_late_results.setdefault(ub_key, [])
                ub_entries.append({
                    "origin_run_id": binding["origin_run_id"],
                    "origin_scan_id": binding["origin_scan_id"],
                    "assessment_bound": False,
                    "unbound_reason": binding["isolated_reason"] or "assessment_unresolved",
                    "payload": clean_payload,
                    "recorded_at": time.time(),
                })
                if len(ub_entries) > MAX_LATE_RESULTS_PER_ORIGIN:
                    del ub_entries[:-MAX_LATE_RESULTS_PER_ORIGIN]
                return binding

            key = (binding["origin_principal"], binding["origin_assessment_id"], binding["origin_scan_id"])
            if key not in self._late_results and len(self._late_results) >= MAX_LATE_RESULT_BUCKETS:
                oldest_key = next(iter(self._late_results))
                self._late_results.pop(oldest_key, None)
            entries = self._late_results.setdefault(key, [])
            entries.append({
                "origin_run_id": binding["origin_run_id"],
                "origin_scan_id": binding["origin_scan_id"],
                "origin_assessment_id": binding["origin_assessment_id"],
                "assessment_bound": True,
                "payload": clean_payload,
                "recorded_at": time.time(),
            })
            if len(entries) > MAX_LATE_RESULTS_PER_ORIGIN:
                del entries[:-MAX_LATE_RESULTS_PER_ORIGIN]
        return binding

    def get_origin_results(
        self,
        *,
        principal: str,
        assessment_id: str,
        scan_id: str,
    ) -> list[dict[str, Any]]:
        key = (principal, safe_assessment_id(assessment_id), str(scan_id or ""))
        with self._lock:
            return deepcopy(self._late_results.get(key, []))

    def get_unbound_summary(
        self,
        *,
        principal: str,
        scan_id: str,
    ) -> dict[str, Any]:
        """同一 principal かつ明示 scan_id の未紐づけ結果について件数と非機密理由だけを返す。

        payload 本文は一切返さず、scan_id が空のときも全バケットを返さない。
        """
        sid = str(scan_id or "").strip()
        if not sid:
            return {"count": 0, "reason": ""}
        with self._lock:
            items = self._unbound_late_results.get((principal, sid), [])
            if not items:
                return {"count": 0, "reason": ""}
            return {
                "count": len(items),
                "reason": "assessment_unresolved",
            }


__all__ = [
    "ASSISTANCE_MODES",
    "ASSISTANCE_MODE_IDS",
    "AssessmentWorkspaceStore",
    "COPILOT_CONTRACT",
    "DEFAULT_WORKSPACE_CONFIG",
    "LEGACY_EXECUTION_MODES",
    "MAX_ASSESSMENTS_PER_PRINCIPAL",
    "MAX_FILTER_KEYS",
    "MAX_SCROLL_TOP",
    "MAX_SELECTION_KEYS",
    "PASSIVE_WORK_VIEWS",
    "TransitionEvaluation",
    "WORKSPACE_MODEL_VERSION",
    "WORK_VIEWS",
    "WORK_VIEW_IDS",
    "bind_late_result",
    "build_workspace_descriptor",
    "combine_permissions_non_additive",
    "evaluate_assistance_combinations",
    "evaluate_llm_governance",
    "evaluate_view_transition",
    "is_privilege_downgrade",
    "load_workspace_config",
    "preview_legacy_migration",
    "principal_digest",
    "redact_workspace_state",
    "safe_assessment_id",
]
