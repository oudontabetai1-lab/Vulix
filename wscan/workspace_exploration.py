"""共通ワークスペースの探索開始バックエンド（5 方式の可否判定・権限確認・実行/停止・探索グラフ連携）。

既存の探索専用プロファイル権限境界（permission_boundary.ExecutionProfile.EXPLORATION_ONLY）、
exploration_adapters（HttpCrawlerAdapter / BrowserCrawlerAdapter）、exploration_workers、
llm_exploration_adapter、passive_observation を再利用する。

不変条件:
- 許可対象スコープはサーバー側設定・保存済み Assessment スキャンのみから解決する（自己申告 URL で拡大不可）。
- 開始は共通ワークスペースの単回確認トークン＋サーバー側 PermissionBoundary を必ず通す。
- 認証情報の値（パスワード・Cookie・Bearer・ヘッダ・storage_state 生中身）は一切返さない。
- 手動観測のみ選択時は対象への追加通信を厳密に 0 件に保つ。
- LLM が無効でも決定論的方式（HTTP Crawler / Browser Crawler / 手動観測）は利用可能。
- 探索結果は探索グラフ（Knowledge/Task/Crawl 投影）へ接続し、Scan Findings や Advisor 助言と混同しない。
"""
from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any, Mapping, Sequence

import httpx

from wscan.crawler_provider import CrawlerProviderState
from wscan.exploration_adapters import BrowserCrawlerAdapter, HttpCrawlerAdapter
from wscan.intervention import ScanController
from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline, compact_envelope_for_audit_log
from wscan.sasori_provider import (
    SasoriProvider,
    check_sasori_availability,
    is_https_url,
    is_loopback_target_url,
    resolve_sasori_dir,
)
from wscan.permission_boundary import (
    BoundaryBudget,
    DenialReason,
    EXPLORATION_METHODS,
    ExecutionProfile,
    PermissionBoundary,
    SAFE_READ_ONLY_HTTP_METHODS,
    denial_message,
)
from wscan.runtime_scope_guard import ScopePolicy, evaluate_scope
from wscan.url_scope import redact_config_url
from wscan.workspace_model import (
    evaluate_llm_governance,
    redact_workspace_state,
    safe_assessment_id,
    MAX_TOTAL_SCOPES,
)

EXPLORATION_METHOD_ORDER: tuple[str, ...] = (
    "http_crawler",
    "browser_crawler",
    "sasori_crawler",
    "llm_browser_agent",
    "manual_observation",
)

EXPLORATION_METHOD_METADATA: dict[str, dict[str, Any]] = {
    "http_crawler": {
        "id": "http_crawler",
        "label": "HTTP Crawler",
        "description": "許可範囲へ GET/HEAD/OPTIONS のみ送信してリンク・ページ構造を決定論的に収集（LLM 不要）。",
        "deterministic": True,
        "requires_llm": False,
        "zero_additional_tx": False,
        "requires_exploration_flag": True,
        "requires_scope": True,
        "requires_authenticated_session": False,
    },
    "browser_crawler": {
        "id": "browser_crawler",
        "label": "決定論的 Browser Crawler",
        "description": "許可範囲をブラウザで決定論的に巡回し、画面遷移・DOM 構造を観測（LLM 不要）。",
        "deterministic": True,
        "requires_llm": False,
        "zero_additional_tx": False,
        "requires_exploration_flag": True,
        "requires_scope": True,
        "requires_authenticated_session": False,
    },
    "sasori_crawler": {
        "id": "sasori_crawler",
        "label": "Sasori Browser Crawler",
        "description": "OWASP Sasori 決定論的ブラウザクローラ（全通信をローカル制御プロキシ経由で強制し、GET/HEAD/OPTIONS のみ許可・本文付き/Upgrade/除外 URL/スコープ外/HTTPS は遮断。LLM 不要）。",
        "deterministic": True,
        "requires_llm": False,
        "zero_additional_tx": False,
        "requires_exploration_flag": True,
        "requires_scope": True,
        "requires_authenticated_session": False,
    },
    "llm_browser_agent": {
        "id": "llm_browser_agent",
        "label": "LLM Browser Agent",
        "description": "隔離ブラウザ上で LLM が探索専用プロファイル境界内の遷移計画を補助（要 LLM・要認証済みセッション）。",
        "deterministic": False,
        "requires_llm": True,
        "zero_additional_tx": False,
        "requires_exploration_flag": True,
        "requires_scope": True,
        "requires_authenticated_session": True,
    },
    "manual_observation": {
        "id": "manual_observation",
        "label": "手動観測",
        "description": "人のブラウザ操作を受動記録するのみ。対象への追加通信は発生しません（LLM 不要）。",
        "deterministic": True,
        "requires_llm": False,
        "zero_additional_tx": True,
        "requires_exploration_flag": False,
        "requires_scope": False,
        "requires_authenticated_session": False,
    },
}

DEFAULT_EXPLORATION_BUDGET: dict[str, int] = {
    "max_steps": 25,
    "max_requests": 50,
    "max_duration_seconds": 180,
    "max_concurrency": 1,
}

MAX_BUDGET_STEPS = 200
MAX_BUDGET_REQUESTS = 500
MAX_BUDGET_DURATION_SECONDS = 1800
MAX_BUDGET_CONCURRENCY = 2
MAX_EXPLORATION_OBSERVATIONS = 500


def normalize_exploration_budget(raw: Mapping[str, Any] | None) -> dict[str, int]:
    """探索予算を安全上限内で正規化する（純粋関数）。"""
    src = raw if isinstance(raw, Mapping) else {}

    def _int_bound(key: str, default: int, lo: int, hi: int) -> int:
        val = src.get(key, default)
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"{key} must be an integer")
        try:
            num = int(val)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key} must be an integer") from exc
        if num < lo or num > hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
        return num

    return {
        "max_steps": _int_bound("max_steps", DEFAULT_EXPLORATION_BUDGET["max_steps"], 1, MAX_BUDGET_STEPS),
        "max_requests": _int_bound("max_requests", DEFAULT_EXPLORATION_BUDGET["max_requests"], 1, MAX_BUDGET_REQUESTS),
        "max_duration_seconds": _int_bound("max_duration_seconds", DEFAULT_EXPLORATION_BUDGET["max_duration_seconds"], 5, MAX_BUDGET_DURATION_SECONDS),
        "max_concurrency": _int_bound("max_concurrency", DEFAULT_EXPLORATION_BUDGET["max_concurrency"], 1, MAX_BUDGET_CONCURRENCY),
    }


def summarize_auth_session_status(
    config: Mapping[str, Any] | None,
    *,
    manual_session_active: bool = False,
    storage_state_path: str = "",
) -> dict[str, Any]:
    """認証済みセッションの状態だけを非秘匿で要約する（生の認証値は一切保持・返却しない）。"""
    cfg = config if isinstance(config, Mapping) else {}
    has_credentials_configured = bool(
        cfg.get("auth_user")
        or cfg.get("auth_pass")
        or cfg.get("cookies")
        or cfg.get("bearer")
        or cfg.get("headers")
    )
    has_storage_state = False
    if str(storage_state_path or "").strip():
        from wscan.llm_exploration_adapter import parse_isolated_storage_state, ExplorationAdapterDenied
        try:
            parse_isolated_storage_state(storage_state_path)
            has_storage_state = True
        except ExplorationAdapterDenied:
            pass
    authenticated_session_ready = has_storage_state

    if has_storage_state:
        label = "認証済み storage_state セッション選択済み（認証情報の値は非表示）"
    elif manual_session_active:
        label = "手動ブラウザ稼働中・LLM 用の認証済み隔離セッションは未選択（認証情報の値は非表示）"
    elif has_credentials_configured:
        label = "認証設定あり・隔離セッション未選択（探索専用ではモデルによる自動ログイン不可・認証情報の値は非表示）"
    else:
        label = "未設定（非認証での読取探索のみ可・認証情報の値は非表示）"

    return {
        "authenticated_session_ready": authenticated_session_ready,
        "credentials_configured": has_credentials_configured,
        "manual_session_active": bool(manual_session_active),
        "storage_state_selected": has_storage_state,
        "storage_state_configured": bool(str(storage_state_path or "").strip()),
        "label": label,
        "values_exposed": False,
    }


_SASORI_UNAVAILABLE_MESSAGES: dict[str, str] = {
    "feature_disabled": "利用不可: features.sasori_crawl が無効です。",
    "sasori_binary_missing": "利用不可: Sasori が未導入、または実行ファイルが見つかりません。",
    "unsupported_version": "利用不可: Sasori の版（SHA）が確認できないか固定版と一致しません。",
    "node_missing": "利用不可: Node.js 実行環境が見つかりません。",
    "https_target_unsupported": "利用不可: HTTPS の対象は TLS 復号が未実装のため利用できません。",
    "non_loopback_scope_unsupported": "利用不可: loopback（127.0.0.1 / localhost）以外のスコープはサポートしていません。",
    "control_proxy_required": "利用不可: Sasori の制御プロキシが利用できないため探索方式として利用できません。",
}


def _scope_has_https_url(scope_policy: ScopePolicy | None) -> bool:
    if scope_policy is None:
        return False
    urls = (
        list(scope_policy.target_urls or ())
        + list(scope_policy.access_urls or ())
        + list(getattr(scope_policy, "allowed_external_origins", ()) or ())
    )
    login_url = str(getattr(scope_policy, "login_url", "") or "").strip()
    if login_url:
        urls.append(login_url)
    return any(is_https_url(u) for u in urls)


def _scope_urls_all_loopback(scope_policy: ScopePolicy | None) -> bool:
    if scope_policy is None or not scope_policy.is_configured:
        return False
    primary_urls = list(scope_policy.target_urls or ()) + list(scope_policy.access_urls or ())
    if not primary_urls:
        return False
    extra_urls = list(getattr(scope_policy, "allowed_external_origins", ()) or ())
    login_url = str(getattr(scope_policy, "login_url", "") or "").strip()
    if login_url:
        extra_urls.append(login_url)
    return all(is_loopback_target_url(u) for u in primary_urls + extra_urls)


def evaluate_exploration_methods(
    *,
    llm_cfg: Mapping[str, Any] | None = None,
    exploration_only_enabled: bool = False,
    scope_policy: ScopePolicy | None = None,
    auth_session: Mapping[str, Any] | None = None,
    browser_runtime_available: bool = True,
    sasori_crawl_enabled: bool = False,
    sasori_dir: str = "",
    sasori_node_executable: str | None = None,
    sasori_control_proxy_available: bool = True,
    scope_reason: str = "",
) -> list[dict[str, Any]]:
    """探索専用プロファイルの 5 方式それぞれの利用可否と使えない理由を返す（純粋関数）。"""
    gov = evaluate_llm_governance(llm_cfg)
    scope_ok = bool(scope_policy is not None and scope_policy.is_configured)
    auth_ready = bool((auth_session or {}).get("authenticated_session_ready", False))

    results: list[dict[str, Any]] = []
    for method_id in EXPLORATION_METHOD_ORDER:
        meta = deepcopy(EXPLORATION_METHOD_METADATA[method_id])
        available = True
        status = "available"
        reason_code = ""
        reason = ""

        if method_id == "manual_observation":
            available = True
            status = "available"
            reason = "対象への追加通信なし（受動記録のみ・LLM 不要）。"
        else:
            if meta["requires_exploration_flag"] and not exploration_only_enabled:
                available = False
                status = "insufficient_permission"
                reason_code = DenialReason.FEATURE_DISABLED.value
                reason = "権限不足: 探索専用プロファイル境界（features.exploration_only_profile）を有効にしてください。"
            elif meta["requires_scope"] and not scope_ok:
                available = False
                status = "unavailable"
                reason_code = DenialReason.UNCONFIGURED_SCOPE.value
                reason = scope_reason or "データなし: サーバー側で許可対象スコープ（URL）が設定されていません。"
            elif method_id == "browser_crawler" and not browser_runtime_available:
                available = False
                status = "unavailable"
                reason_code = "browser_runtime_unavailable"
                reason = "利用不可: 決定論的 Browser Crawler のブラウザ実行環境が利用できません。"
            elif method_id == "browser_crawler" and (auth_session or {}).get("storage_state_configured") and not auth_ready:
                available = False
                status = "insufficient_permission"
                reason_code = "invalid_selected_session"
                reason = "権限不足: 選択済み認証セッションを検証できません。設定を確認してください。"
            elif method_id == "sasori_crawler":
                sasori_avail = check_sasori_availability(
                    feature_enabled=sasori_crawl_enabled,
                    sasori_dir=sasori_dir,
                    node_executable=sasori_node_executable,
                )
                if not sasori_avail.available:
                    available = False
                    status = "unavailable"
                    reason_code = sasori_avail.reason
                    reason = _SASORI_UNAVAILABLE_MESSAGES.get(
                        sasori_avail.reason,
                        f"利用不可: Sasori Provider を利用できません（{sasori_avail.reason}）。",
                    )
                elif not _scope_urls_all_loopback(scope_policy):
                    available = False
                    status = "unavailable"
                    reason_code = "non_loopback_scope_unsupported"
                    reason = _SASORI_UNAVAILABLE_MESSAGES["non_loopback_scope_unsupported"]
                elif _scope_has_https_url(scope_policy):
                    available = False
                    status = "unavailable"
                    reason_code = "https_target_unsupported"
                    reason = _SASORI_UNAVAILABLE_MESSAGES["https_target_unsupported"]
                elif not sasori_control_proxy_available:
                    available = False
                    status = "unavailable"
                    reason_code = "control_proxy_required"
                    reason = _SASORI_UNAVAILABLE_MESSAGES["control_proxy_required"]
            elif method_id == "llm_browser_agent":
                if not gov["llm_enabled"]:
                    available = False
                    status = "llm_disabled"
                    reason_code = "llm_disabled"
                    reason = "LLM 無効のため LLM Browser Agent は利用できません（HTTP Crawler / 決定論的 Browser Crawler / 手動観測は利用可能）。"
                elif not gov["external_consent_allowed"]:
                    available = False
                    status = "insufficient_permission"
                    reason_code = "external_consent_required"
                    reason = f"LLM 送信ポリシー制限により利用不可: {gov['external_consent_reason']}"
                elif not auth_ready:
                    available = False
                    status = "insufficient_permission"
                    reason_code = "human_session_selection_required"
                    reason = "権限不足: LLM Browser Agent には人間が選択・検証した認証済みセッションが必要です。"
                elif not browser_runtime_available:
                    available = False
                    status = "unavailable"
                    reason_code = "browser_runtime_unavailable"
                    reason = "利用不可: 隔離ブラウザ実行環境が利用できません。"

        results.append({
            **meta,
            "available": available,
            "availability_status": status,
            "reason_code": reason_code,
            "reason": reason,
        })
    return results


def build_exploration_preflight_summary(
    *,
    assessment_id: str,
    scan_id: str,
    scope_policy: ScopePolicy | None,
    auth_session: Mapping[str, Any],
    budget: Mapping[str, int],
    selected_methods: Sequence[str],
    llm_governance: Mapping[str, Any],
) -> dict[str, Any]:
    """開始前に明示する許可対象・操作範囲・認証済みセッション・予算の要約を作る（純粋関数）。"""
    def _display_url(u: str) -> str:
        # userinfo・query・fragment は中身を見ずに丸ごと伏せてから表示する。
        return redact_workspace_state(redact_config_url(u))

    safe_targets = [_display_url(u) for u in (scope_policy.target_urls if scope_policy else ())]
    safe_access = [_display_url(u) for u in (scope_policy.access_urls if scope_policy else ())]
    safe_exclude = [_display_url(u) for u in (scope_policy.exclude_urls if scope_policy else ())]
    methods = [m for m in selected_methods if m in EXPLORATION_METHODS]
    manual_only = bool(methods) and set(methods) == {"manual_observation"}

    return {
        "assessment_id": safe_assessment_id(assessment_id),
        "scan_id": str(scan_id or ""),
        "profile": ExecutionProfile.EXPLORATION_ONLY.value,
        "separation_notice": "探索専用プロファイルの結果は探索グラフへ接続します。既存の Scan 実行（能動検査）や Advisor の助言とは分離されます。",
        "allowed_targets": {
            "configured": bool(scope_policy and scope_policy.is_configured),
            "target_urls": safe_targets,
            "access_urls": safe_access,
            "exclude_urls": safe_exclude,
        },
        "operation_scope": {
            "allowed_http_methods": sorted(SAFE_READ_ONLY_HTTP_METHODS),
            "active_scanner_allowed": False,
            "state_changing_allowed": False,
            "arbitrary_command_allowed": False,
            "description": (
                "手動観測のみ（受動記録・対象への追加通信ゼロ）"
                if manual_only
                else (
                    "許可範囲内の読取専用探索（GET/HEAD/OPTIONS のみ許可・能動スキャナおよび状態変更操作は禁止。"
                    "Sasori の全通信はローカル制御プロキシを通し、本文付き・WebSocket/Upgrade・除外 URL・スコープ外・HTTPS を送信前に遮断します）"
                    if "sasori_crawler" in methods
                    else "許可範囲内の読取専用探索（GET/HEAD/OPTIONS・能動スキャナおよび状態変更操作は禁止）"
                )
            ),
        },
        "auth_session": deepcopy(dict(auth_session)),
        "budget": deepcopy(dict(budget)),
        "budget_notes": (
            ["Sasori Browser Crawler には最大秒数（max_duration_seconds）とプロセス全体の同時実行上限（1）のみ適用され、max_steps / max_requests は適用されません。"]
            if "sasori_crawler" in methods
            else []
        ),
        "selected_methods": methods,
        "zero_additional_tx": manual_only,
        "llm_enabled": bool(llm_governance.get("llm_enabled", False)),
        "deterministic_usable_without_llm": True,
        "graph_link": f"#/crawl?mode=graph&scan={scan_id}" if scan_id else "#/crawl?mode=graph",
    }


def methods_fingerprint(methods: Sequence[str], budget: Mapping[str, int]) -> str:
    payload = json.dumps(
        {"methods": sorted(set(methods)), "budget": dict(budget)},
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


MANUAL_OBSERVATION_CONFLICT_MESSAGE = (
    "手動観測は別の Assessment で実行中です。そちらを停止してから開始してください。"
)


class WorkspaceExplorationManager:
    """Assessment ごとの 5 方式探索ランタイム状態と探索観測（探索グラフ投影用）を管理する。"""

    def __init__(self, server=None) -> None:
        self.server = server
        self._lock = threading.Lock()
        self._runs: dict[tuple[str, str], dict[str, Any]] = {}
        self._tasks: dict[tuple[str, str, str], asyncio.Task[Any]] = {}
        self._sasori_controllers: dict[tuple[str, str], ScanController] = {}
        self._owned_sasori_providers: set[Any] = set()
        self._observations: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._projected: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._manual_sources: dict[tuple[str, str], list[tuple[Any, Any]]] = {}

    def _bucket_locked(self, principal: str, assessment_id: str) -> dict[str, Any]:
        key = (str(principal or "local-unauthenticated"), safe_assessment_id(assessment_id))
        bucket = self._runs.get(key)
        if bucket is None:
            if len(self._runs) >= MAX_TOTAL_SCOPES:
                inactive = [k for k, value in self._runs.items()
                            if not any(m["state"] == "running" for m in value["methods"].values())]
                if not inactive:
                    raise ValueError("exploration_capacity_reached")
                oldest = min(inactive, key=lambda k: self._runs[k]["updated_at"])
                self._runs.pop(oldest)
                for item in [k for k in self._observations if k[0] == oldest[1]]:
                    self._observations.pop(item, None)
                    self._projected.pop(item, None)
            bucket = {
                "run_id": "",
                "scan_id": "",
                "methods": {
                    mid: {
                        "state": "idle",
                        "started_at": None,
                        "stopped_at": None,
                        "observed_count": 0,
                        "last_reason": "",
                        "zero_additional_tx": mid == "manual_observation",
                    }
                    for mid in EXPLORATION_METHOD_ORDER
                },
                "budget": deepcopy(DEFAULT_EXPLORATION_BUDGET),
                "updated_at": time.time(),
            }
            self._runs[key] = bucket
        return bucket

    def get_method_states(self, principal: str, assessment_id: str) -> dict[str, dict[str, Any]]:
        with self._lock:
            return deepcopy(self._bucket_locked(principal, assessment_id)["methods"])

    def has_active_network_exploration(self) -> tuple[bool, dict[str, Any] | None]:
        """追加通信を伴う探索方式（manual_observation 以外）が実行中かを返す。"""
        with self._lock:
            for (_principal, aid), bucket in self._runs.items():
                for mid, st in bucket["methods"].items():
                    if mid == "manual_observation":
                        continue
                    if st.get("state") == "running":
                        return True, {
                            "kind": "exploration",
                            "id": f"{mid}:{bucket.get('run_id') or aid}",
                            "status": "running",
                            "method": mid,
                            "assessment_id": aid,
                        }
        return False, None

    def get_observations(self, assessment_id: str, scan_id: str = "") -> list[dict[str, Any]]:
        safe_aid = safe_assessment_id(assessment_id)
        with self._lock:
            rows = list(self._observations.get((safe_aid, str(scan_id or "")), []))
            for key, sources in self._manual_sources.items():
                bucket = self._runs.get(key, {})
                if key[1] == safe_aid and bucket.get("scan_id", "") == str(scan_id or ""):
                    for source, _config in sources:
                        started = bucket["methods"]["manual_observation"].get("started_at") or float("inf")
                        rows.extend(row for row in source.list_envelopes(limit=MAX_EXPLORATION_OBSERVATIONS)
                                    if float(row.get("captured_at") or 0) >= started)
            return deepcopy(self._projected.get((safe_aid, str(scan_id or "")), [])) + [{
                "id": row.get("capture_id", ""),
                "url": (row.get("http") or {}).get("url", row.get("url", "")),
                "method": (row.get("http") or {}).get("method", "GET"),
                "status": (row.get("http") or {}).get("status", 0),
                "timestamp": row.get("captured_at", 0),
                "session_id": row.get("session_id", ""),
                "actor": row.get("actor", "scanner"),
                "observation": compact_envelope_for_audit_log(row),
            } for row in deepcopy(rows)]

    def _record_observation(self, assessment_id: str, scan_id: str, envelope: Mapping[str, Any]) -> None:
        safe_aid = safe_assessment_id(assessment_id)
        key = (safe_aid, str(scan_id or ""))
        with self._lock:
            bucket = self._observations.setdefault(key, [])
            bucket.append(deepcopy(dict(envelope)))
            if len(bucket) > MAX_EXPLORATION_OBSERVATIONS:
                del bucket[:-MAX_EXPLORATION_OBSERVATIONS]

    def manual_observation_conflict(self, principal: str, assessment_id: str) -> str:
        """手動観測の受信元が別 Assessment に使われていれば、その理由文を返す（なければ空）。"""
        if self.server is None or not self._manual_sources:
            return ""
        if (principal, safe_assessment_id(assessment_id)) in self._manual_sources:
            return ""
        return MANUAL_OBSERVATION_CONFLICT_MESSAGE

    async def start_methods(
        self,
        *,
        principal: str,
        assessment_id: str,
        scan_id: str,
        methods: Sequence[str],
        scope_policy: ScopePolicy | None,
        budget: Mapping[str, int],
        exploration_only_enabled: bool,
        sasori_crawl_enabled: bool = False,
        sasori_dir: str = "",
        sasori_required: bool = False,
        sasori_node_executable: str | None = None,
        sasori_control_proxy_available: bool = True,
        sasori_provider_factory: Any = None,
    ) -> dict[str, Any]:
        safe_aid = safe_assessment_id(assessment_id)
        if "manual_observation" in methods and self.manual_observation_conflict(principal, safe_aid):
            raise ValueError("manual_observation_owned_by_another_assessment")
        run_id = f"exp-{int(time.time() * 1000)}"
        now = time.time()
        if "manual_observation" in methods and self.server is not None:
            if self._manual_sources and (principal, safe_aid) not in self._manual_sources:
                raise ValueError("manual_observation_owned_by_another_assessment")
            sources = [self.server.observation_pipeline]
            session = getattr(self.server, "manual_crawl_session", None)
            if session is not None and getattr(session, "observation_pipeline", None) is not None:
                sources.append(session.observation_pipeline)
            saved = []
            for source in sources:
                saved.append((source, source.config))
                source.configure(replace(source.config, enabled=True, paused=False,
                    scan_id=str(scan_id or ""), capture_bodies=False,
                    target_urls=tuple(scope_policy.target_urls) if scope_policy else (),
                    access_urls=tuple(scope_policy.access_urls) if scope_policy else (),
                    exclude_urls=tuple(scope_policy.exclude_urls) if scope_policy else ()))
                await source.start()
            self._manual_sources[(principal, safe_aid)] = saved

        with self._lock:
            bucket = self._bucket_locked(principal, safe_aid)
            bucket["run_id"] = run_id
            bucket["scan_id"] = str(scan_id or "")
            bucket["budget"] = deepcopy(dict(budget))
            bucket["updated_at"] = now
            for mid in methods:
                bucket["methods"][mid].update({
                    "state": "running",
                    "run_id": run_id,
                    "started_at": now,
                    "stopped_at": None,
                    "observed_count": 0,
                    "completeness": "",
                    "completeness_reasons": [],
                    "notes": [],
                    "last_reason": "手動観測（受動記録のみ・追加通信なし）" if mid == "manual_observation" else "実行中",
                })

        for mid in methods:
            if mid == "manual_observation":
                # 手動観測は対象への追加通信を行わない（受動状態フラグのみ）
                continue
            task_key = (principal, safe_aid, mid)
            old_task = self._tasks.get(task_key)
            if old_task is not None and not old_task.done():
                old_task.cancel()
            if mid == "http_crawler":
                task = asyncio.create_task(
                    self._run_http_crawler(
                        principal=principal,
                        assessment_id=safe_aid,
                        scan_id=scan_id,
                        scope_policy=scope_policy,
                        budget=budget,
                        exploration_only_enabled=exploration_only_enabled,
                    )
                )
                self._tasks[task_key] = task
            elif mid == "llm_browser_agent":
                self._tasks[task_key] = asyncio.create_task(self._run_llm(
                    principal=principal, assessment_id=safe_aid, scan_id=scan_id,
                    scope_policy=scope_policy, budget=budget))
            elif mid == "browser_crawler":
                task = asyncio.create_task(
                    self._run_browser_crawler_safe(
                        principal=principal,
                        assessment_id=safe_aid,
                        scan_id=scan_id,
                        scope_policy=scope_policy,
                        budget=budget,
                        exploration_only_enabled=exploration_only_enabled,
                    )
                )
                self._tasks[task_key] = task
            elif mid == "sasori_crawler":
                task = asyncio.create_task(
                    self._run_sasori_crawler(
                        principal=principal,
                        assessment_id=safe_aid,
                        scan_id=scan_id,
                        run_id=run_id,
                        scope_policy=scope_policy,
                        budget=budget,
                        exploration_only_enabled=exploration_only_enabled,
                        sasori_crawl_enabled=sasori_crawl_enabled,
                        sasori_dir=sasori_dir,
                        sasori_required=sasori_required,
                        sasori_node_executable=sasori_node_executable,
                        sasori_control_proxy_available=sasori_control_proxy_available,
                        sasori_provider_factory=sasori_provider_factory,
                    )
                )
                self._tasks[task_key] = task

        return {
            "run_id": run_id,
            "methods": self.get_method_states(principal, safe_aid),
        }

    async def _run_http_crawler(self, *, principal, assessment_id, scan_id,
                                scope_policy, budget, exploration_only_enabled,
                                method="http_crawler"):
        pipeline = None
        browser = None
        try:
            if scope_policy is None or not scope_policy.is_configured:
                raise RuntimeError("unconfigured_scope")
            boundary = PermissionBoundary(
                ExecutionProfile.EXPLORATION_ONLY, scope_policy=scope_policy,
                feature_enabled=exploration_only_enabled,
                budget=BoundaryBudget(max_steps=budget["max_steps"],
                    max_requests=budget["max_requests"],
                    max_concurrent_workers=budget["max_concurrency"]))
            pipeline = PassiveObservationPipeline(ObservationConfig(
                enabled=True, capture_bodies=False,
                target_urls=tuple(scope_policy.target_urls),
                access_urls=tuple(scope_policy.access_urls),
                exclude_urls=tuple(scope_policy.exclude_urls)))
            await pipeline.start()
            seeds = list(scope_policy.target_urls or scope_policy.access_urls)
            kwargs = dict(approved=True,
                in_scope=lambda u: evaluate_scope(u, scope_policy).allowed,
                permission=lambda u, m: m.upper() in SAFE_READ_ONLY_HTTP_METHODS,
                pipeline=pipeline, boundary=boundary)
            async with asyncio.timeout(budget["max_duration_seconds"]):
                if method == "browser_crawler":
                    from wscan.browser import BrowserManager
                    browser = BrowserManager(headless=True, target_url=seeds[0])
                    await browser.init()
                    selected_state = str((self.server.default_scan_cfg or {}).get("storage_state", "")) if self.server else ""
                    if selected_state:
                        from wscan.llm_exploration_adapter import parse_isolated_storage_state
                        state = parse_isolated_storage_state(selected_state)
                        await browser._context.close()
                        browser._context = await browser._browser.new_context(
                            **{**browser._context_options(), "storage_state": state,
                               "service_workers": "block", "accept_downloads": False})
                        browser.page = await browser._context.new_page()
                    session = browser.browser_session
                    session.permission_boundary = boundary
                    adapter = BrowserCrawlerAdapter(browser=browser,
                        selected_session_id=session.session_id,
                        authenticated=True, **kwargs)
                    await adapter.run(seeds)
                else:
                    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                        adapter = HttpCrawlerAdapter(client=client, **kwargs)
                        await adapter.run(seeds)
            await pipeline.drain()
            envelopes = pipeline.list_envelopes(limit=MAX_EXPLORATION_OBSERVATIONS)
            for env in envelopes:
                self._record_observation(assessment_id, scan_id, env)
            with self._lock:
                state = self._bucket_locked(principal, assessment_id)["methods"][method]
                state.update(state="completed", stopped_at=time.time(),
                    observed_count=len(envelopes),
                    last_reason=adapter.state.stopped_reason or "完了")
        except asyncio.CancelledError:
            with self._lock:
                self._bucket_locked(principal, assessment_id)["methods"][method].update(
                    state="stopped", stopped_at=time.time(), last_reason="ユーザー操作により停止")
            raise
        except Exception as exc:
            with self._lock:
                self._bucket_locked(principal, assessment_id)["methods"][method].update(
                    state="failed", stopped_at=time.time(), last_reason=type(exc).__name__)
        finally:
            if pipeline is not None:
                await pipeline.stop()
            if browser is not None:
                await browser.close()

    async def _run_browser_crawler_safe(self, **kwargs):
        await self._run_http_crawler(method="browser_crawler", **kwargs)

    def _update_sasori_state_if_current(
        self,
        principal: str,
        assessment_id: str,
        run_id: str,
        updates: Mapping[str, Any],
    ) -> bool:
        """自分の run_id と一致するときだけ状態を更新する（停止直後の再開による上書きを防止）。"""
        with self._lock:
            st = self._bucket_locked(principal, assessment_id)["methods"]["sasori_crawler"]
            current_run_id = st.get("run_id", "")
            if run_id and current_run_id and current_run_id != run_id:
                return False
            st.update(updates)
            return True

    async def _run_sasori_crawler(
        self,
        *,
        principal: str,
        assessment_id: str,
        scan_id: str,
        run_id: str = "",
        scope_policy: ScopePolicy | None,
        budget: Mapping[str, int],
        exploration_only_enabled: bool,
        sasori_crawl_enabled: bool = False,
        sasori_dir: str = "",
        sasori_required: bool = False,
        sasori_node_executable: str | None = None,
        sasori_control_proxy_available: bool = True,
        sasori_provider_factory: Any = None,
    ) -> None:
        """探索専用プロファイル境界（EXPLORATION_ONLY）下で SasoriProvider を実行する。"""
        ctrl_key = (principal, assessment_id)
        controller = ScanController()
        self._sasori_controllers[ctrl_key] = controller
        provider = None
        try:
            if scope_policy is None or not scope_policy.is_configured:
                self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                    "state": "failed",
                    "stopped_at": time.time(),
                    "completeness": "partial",
                    "completeness_reasons": ["unconfigured_scope"],
                    "last_reason": "unconfigured_scope",
                })
                return

            boundary = PermissionBoundary(
                ExecutionProfile.EXPLORATION_ONLY,
                scope_policy=scope_policy,
                feature_enabled=exploration_only_enabled,
                budget=BoundaryBudget(
                    max_steps=budget["max_steps"],
                    max_requests=budget["max_requests"],
                    max_concurrent_workers=budget["max_concurrency"],
                ),
            )
            launch_decision = boundary.check_launch()
            if launch_decision.denied:
                self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                    "state": "failed",
                    "stopped_at": time.time(),
                    "completeness": "partial",
                    "completeness_reasons": [launch_decision.reason_code],
                    "last_reason": launch_decision.reason_code,
                })
                return

            if not _scope_urls_all_loopback(scope_policy):
                self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                    "state": "failed",
                    "stopped_at": time.time(),
                    "completeness": "partial",
                    "completeness_reasons": ["non_loopback_scope_unsupported"],
                    "last_reason": "non_loopback_scope_unsupported",
                })
                return

            if _scope_has_https_url(scope_policy):
                self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                    "state": "failed",
                    "stopped_at": time.time(),
                    "completeness": "partial",
                    "completeness_reasons": ["https_target_unsupported"],
                    "last_reason": "https_target_unsupported",
                })
                return

            if not sasori_control_proxy_available:
                self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                    "state": "failed",
                    "stopped_at": time.time(),
                    "completeness": "partial",
                    "completeness_reasons": ["control_proxy_required"],
                    "last_reason": "control_proxy_required",
                })
                return

            seeds = list(dict.fromkeys(scope_policy.target_urls or scope_policy.access_urls))
            entry_url = seeds[0]
            skipped_seeds = seeds[1:]
            resolved_dir = sasori_dir or resolve_sasori_dir(
                getattr(self.server, "_sasori_operator_cfg", None) if self.server is not None else None
            )
            max_duration = max(
                5,
                min(
                    int(budget.get("max_duration_seconds", DEFAULT_EXPLORATION_BUDGET["max_duration_seconds"])),
                    MAX_BUDGET_DURATION_SECONDS,
                ),
            )

            # プロセス全体共有の既定セマフォ（同時実行上限 1）を利用するため concurrency_semaphore は上書きしない
            provider_kwargs: dict[str, Any] = {
                "feature_enabled": sasori_crawl_enabled,
                "sasori_dir": resolved_dir,
                "sasori_required": sasori_required,
                "node_executable": sasori_node_executable,
                "permission_boundary": boundary,
                "controller": controller,
                "scope_policy": scope_policy,
                "allowed_methods": tuple(sorted(SAFE_READ_ONLY_HTTP_METHODS)),
                "allow_request_body": False,
            }
            if callable(sasori_provider_factory):
                provider = sasori_provider_factory(**provider_kwargs)
            else:
                provider = SasoriProvider(**provider_kwargs)
            with self._lock:
                self._owned_sasori_providers.add(provider)

            result = await provider.run(
                entry_url,
                max_duration_seconds=float(max_duration),
                record_crawl_graph=True,
                headless=True,
            )

            # 探索経路は BFS フォールバックを実行しないため、fallback note は出力しない（L2）
            notes = [n for n in result.notes if not str(n).startswith("sasori_fallback_to_bfs:")]
            comp_reasons = list(result.completeness_reasons)
            completeness = result.completeness

            # 複数 seed がある場合は 2 件目以降が未実行である旨を明示し partial とする（M3）
            if skipped_seeds:
                notes.append(f"sasori_additional_seeds_skipped:{len(skipped_seeds)}")
                if "sasori_additional_seeds_skipped" not in comp_reasons:
                    comp_reasons.append("sasori_additional_seeds_skipped")
                if completeness == "complete":
                    completeness = "partial"

            # 偽の completed を出さないよう、CrawlerProviderState と completeness に厳密に従う
            if result.state == CrawlerProviderState.COMPLETED and completeness == "complete" and not skipped_seeds:
                ui_state = "completed"
                reason_text = "完了"
            elif result.state == CrawlerProviderState.COMPLETED and skipped_seeds:
                ui_state = "partial"
                reason_text = "sasori_additional_seeds_skipped"
            elif result.state == CrawlerProviderState.PARTIAL:
                ui_state = "partial"
                reason_text = result.reason or "partial"
            elif result.state == CrawlerProviderState.UNKNOWN:
                ui_state = "unknown"
                reason_text = result.reason or "empty_scan"
            elif result.state == CrawlerProviderState.CANCELLED:
                ui_state = "cancelled"
                reason_text = result.reason or "ユーザー操作により停止"
            else:
                ui_state = "failed"
                reason_text = result.reason or result.state.value

            self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                "state": ui_state,
                "stopped_at": time.time(),
                "observed_count": int(result.node_count),
                "completeness": completeness,
                "completeness_reasons": comp_reasons,
                "fallback_provider": "",
                "notes": notes,
                "last_reason": reason_text,
            })
        except asyncio.CancelledError:
            self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                "state": "cancelled",
                "stopped_at": time.time(),
                "completeness": "partial",
                "completeness_reasons": ["scan_aborted"],
                "last_reason": "ユーザー操作により停止",
            })
            raise
        except Exception as exc:
            self._update_sasori_state_if_current(principal, assessment_id, run_id, {
                "state": "failed",
                "stopped_at": time.time(),
                "completeness": "partial",
                "completeness_reasons": ["scan_error"],
                "last_reason": type(exc).__name__,
            })
        finally:
            if provider is not None:
                with self._lock:
                    self._owned_sasori_providers.discard(provider)
            if self._sasori_controllers.get(ctrl_key) is controller:
                self._sasori_controllers.pop(ctrl_key, None)

    async def _run_llm(self, *, principal, assessment_id, scan_id, scope_policy, budget):
        try:
            from wscan.llm_agent_browser import AgentBrowserScanner
            from wscan.request_logger import RequestLogger
            from wscan.workspace_api import _effective_llm_cfg
            directory = self.server._scan_dir(scan_id) if self.server else None
            if directory is None or scope_policy is None:
                raise ValueError("audit_storage_required")
            defaults = self.server.default_scan_cfg or {}
            cfg = _effective_llm_cfg(self.server)
            scanner = AgentBrowserScanner(
                target_url=scope_policy.target_urls[0],
                target_urls=list(scope_policy.target_urls),
                access_urls=list(scope_policy.access_urls),
                exclude_urls=list(scope_policy.exclude_urls), checks=[],
                llm_provider=cfg.get("provider", "none"),
                llm_model=cfg.get(("openai" if cfg.get("provider") == "openai_compatible" else cfg.get("provider", "")) + "_model", ""),
                ollama_url=cfg.get("ollama_url", "http://localhost:11434"),
                llm_base_url=cfg.get("openai_base_url", "") if cfg.get("provider") == "openai_compatible" else "",
                storage_state=defaults.get("storage_state", ""),
                harness_output_dir=directory / "exploration",
                request_logger=RequestLogger(directory / "exploration"),
                headless=True, max_steps=budget["max_steps"],
                execution_profile="exploration_only", exploration_only_feature_enabled=True,
                llm_max_retries=defaults.get("llm_max_retries", 2),
                llm_send_policy=cfg.get("llm_send_policy"),
                allow_external_llm=cfg.get("allow_external_llm"),
                allowed_llm_endpoints=cfg.get("allowed_llm_endpoints"))
            scanner._permission_boundary = PermissionBoundary(
                ExecutionProfile.EXPLORATION_ONLY, scope_policy=scope_policy,
                feature_enabled=True, budget=BoundaryBudget(
                    max_steps=budget["max_steps"], max_requests=budget["max_requests"],
                    max_concurrent_workers=budget["max_concurrency"]))
            scanner._permission_boundary.approve_navigation(
                [*scope_policy.target_urls, *scope_policy.access_urls])
            async with asyncio.timeout(budget["max_duration_seconds"]):
                result = await scanner.run()
            from wscan.knowledge_task_views import load_scan_observation_data
            projected = load_scan_observation_data(directory / "exploration", scan_id=scan_id)
            with self._lock:
                self._projected[(assessment_id, scan_id)] = projected.get("traffic_entries", [])[:MAX_EXPLORATION_OBSERVATIONS]
                self._bucket_locked(principal, assessment_id)["methods"]["llm_browser_agent"].update(
                    state="failed" if result.error else "completed", stopped_at=time.time(),
                    last_reason="探索失敗" if result.error else "完了")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            with self._lock:
                self._bucket_locked(principal, assessment_id)["methods"]["llm_browser_agent"].update(
                    state="failed", stopped_at=time.time(), last_reason=type(exc).__name__)

    async def stop_methods(
        self,
        *,
        principal: str,
        assessment_id: str,
        method: str = "all",
    ) -> dict[str, Any]:
        safe_aid = safe_assessment_id(assessment_id)
        targets = (
            list(EXPLORATION_METHOD_ORDER)
            if not method or method == "all"
            else ([method] if method in EXPLORATION_METHODS else [])
        )
        if not targets:
            raise ValueError("unsupported exploration method")

        cancelled_tasks: list[asyncio.Task[Any]] = []
        now = time.time()
        with self._lock:
            bucket = self._bucket_locked(principal, safe_aid)
            for mid in targets:
                if mid == "sasori_crawler":
                    ctrl = self._sasori_controllers.get((principal, safe_aid))
                    if ctrl is not None:
                        ctrl._abort = True
                task = self._tasks.pop((principal, safe_aid, mid), None)
                if task is not None and not task.done():
                    task.cancel()
                    cancelled_tasks.append(task)
                st = bucket["methods"][mid]
                if st["state"] == "running":
                    st["state"] = "stopped"
                    st["stopped_at"] = now
                    st["last_reason"] = "ユーザー操作により停止"
                if mid == "manual_observation":
                    for source, original in self._manual_sources.pop((principal, safe_aid), []):
                        for envelope in source.list_envelopes(limit=MAX_EXPLORATION_OBSERVATIONS):
                            if float(envelope.get("captured_at") or 0) >= (st.get("started_at") or float("inf")):
                                self._record_observation_locked(safe_aid, bucket.get("scan_id", ""), envelope)
                        source.configure(original)
            bucket["updated_at"] = now

        for task in cancelled_tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

        return {
            "stopped": True,
            "auto_resume": False,
            "methods": self.get_method_states(principal, safe_aid),
        }

    def _record_observation_locked(self, assessment_id, scan_id, envelope):
        rows = self._observations.setdefault((assessment_id, scan_id), [])
        rows.append(deepcopy(dict(envelope)))
        if len(rows) > MAX_EXPLORATION_OBSERVATIONS:
            del rows[:-MAX_EXPLORATION_OBSERVATIONS]

    async def stop_all(self) -> None:
        with self._lock:
            keys = list(self._runs.keys())
        try:
            for principal, aid in keys:
                await self.stop_methods(principal=principal, assessment_id=aid, method="all")
        finally:
            with self._lock:
                owned = list(self._owned_sasori_providers)
            for prov in owned:
                try:
                    force_fn = getattr(prov, "_force_cleanup_sync", None)
                    if callable(force_fn):
                        force_fn()
                except Exception:
                    pass


__all__ = [
    "DEFAULT_EXPLORATION_BUDGET",
    "EXPLORATION_METHOD_METADATA",
    "EXPLORATION_METHOD_ORDER",
    "WorkspaceExplorationManager",
    "build_exploration_preflight_summary",
    "evaluate_exploration_methods",
    "methods_fingerprint",
    "normalize_exploration_budget",
    "summarize_auth_session_status",
]
