"""共通ワークスペース API（表示状態・停止確認付き切替・権限再検証・移行プレビューとロールバック）。

実行エンジンや権限境界（wscan/permission_boundary.py, wscan/llm_privacy.py）を弱めず、
既存の /app シェルから共通ヘッダーと作業ビュー移動を安全に扱うためのサーバー側契約。
"""
from __future__ import annotations

from . import output_masks
from wscan.llm_privacy import _JWT_RE, _PRIVATE_KEY_RE, _PROVIDER_KEY_RE

import asyncio
import hashlib
import json
import math
import re
from typing import Any, Mapping

from fastapi import Request
from fastapi.responses import JSONResponse

from wscan.permission_boundary import (
    DenialReason, EXPLORATION_METHODS, ExecutionProfile, parse_execution_profile,
)
from wscan.request_logger import redact_text as _redact_secret_text
from wscan.runtime_scope_guard import ScopePolicy
from wscan.settings_schema import preview_workspace_migration
from wscan.url_scope import has_config_mark, restore_stored_config_urls
from wscan.workspace_exploration import (
    MANUAL_OBSERVATION_CONFLICT_MESSAGE,
    WorkspaceExplorationManager,
    build_exploration_preflight_summary,
    evaluate_exploration_methods,
    methods_fingerprint,
    normalize_exploration_budget,
    summarize_auth_session_status,
)
from wscan.workspace_model import (
    AssessmentWorkspaceStore,
    PASSIVE_WORK_VIEWS,
    _assert_finite_json_value,
    build_workspace_descriptor,
    combine_permissions_non_additive,
    evaluate_llm_governance,
    evaluate_view_transition,
    is_privilege_downgrade,
    load_workspace_config,
    principal_digest,
    redact_workspace_state,
    safe_assessment_id,
)
from wscan.workspace_notifications import (
    AssessmentNotificationStore,
    collect_assessment_notifications_from_server,
    MAX_NOTIFICATIONS_PER_ASSESSMENT,
    collect_assessment_notifications_with_meta,
    filter_notifications,
)


DEFAULT_WORKSPACE_STOP_TIMEOUT_SECONDS = 15.0

_STOP_BARE_KEY_RE = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9._-]{6,}|sk-[A-Za-z0-9._-]{12,}|AIza[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,})\b"
)
_STOP_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._/~-])(?:/[^/\s\"'<>]+/[^\s\"'<>]+|~/[^\s\"'<>]+|\\\\[^\\\s\"'<>]+\\[^\s\"'<>]+|[A-Za-z]:\\[^\s\"'<>]+)"
)
_STOP_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>]+", re.I)
_STOP_OTHER_URL_RE = re.compile(
    r"\b(?!(?:https?|wss?)://)([A-Za-z][A-Za-z0-9+.-]*:)//[^\s\"'<>]+", re.I
)


def _stop_timeout_seconds(server: Any) -> float:
    raw = getattr(server, "_workspace_stop_timeout", DEFAULT_WORKSPACE_STOP_TIMEOUT_SECONDS)
    try:
        val = float(raw)
        if math.isfinite(val) and val > 0:
            return val
    except (TypeError, ValueError):
        pass
    return DEFAULT_WORKSPACE_STOP_TIMEOUT_SECONDS


def _redact_stop_reason(text: str) -> str:
    """停止失敗理由から資格情報・API キー・ローカル絶対パスを除去する。"""
    cleaned = _PRIVATE_KEY_RE.sub("<redacted>", str(text or ""))
    cleaned = redact_workspace_state(_redact_secret_text(cleaned))
    cleaned = _JWT_RE.sub("<redacted>", _PROVIDER_KEY_RE.sub("<redacted>", cleaned))
    cleaned = _STOP_BARE_KEY_RE.sub("<redacted>", cleaned)
    cleaned = _STOP_OTHER_URL_RE.sub(lambda m: m[1] + '//<redacted-path>', cleaned)
    # HTTP/WebSocket のパスは維持し、その外側だけをパスとして検査する。
    pieces = []
    end = 0
    for url in _STOP_URL_RE.finditer(cleaned):
        pieces.append(_STOP_ABS_PATH_RE.sub("<redacted-path>", cleaned[end:url.start()]))
        pieces.append(url[0])
        end = url.end()
    pieces.append(_STOP_ABS_PATH_RE.sub("<redacted-path>", cleaned[end:]))
    cleaned = "".join(pieces)
    # API が付ける説明文の長さも上限内に収める。
    return output_masks.clip(cleaned.strip(), 270)


def _format_stop_exception(exc: BaseException) -> str:
    """停止処理の例外を空でない非機密な理由文へ正規化する。"""
    if isinstance(exc, TimeoutError):
        return "停止処理がタイムアウトしました。"
    msg = _redact_stop_reason(str(exc) or "")
    if not msg:
        return "停止処理に失敗しました。"
    return msg


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON number constant is not allowed: {token}")


def _parse_finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("out-of-range float literal is not allowed")
    return value


async def _parse_strict_json_object(
    request: Request,
    *,
    allow_empty: bool = False,
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    raw_bytes = await request.body()
    if allow_empty and not raw_bytes.strip():
        return {}, None
    try:
        parsed = json.loads(
            raw_bytes.decode("utf-8"),
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
        _assert_finite_json_value(parsed)
    except Exception:
        return None, JSONResponse({"error": "Invalid JSON or non-finite numeric value"}, status_code=400)
    if not isinstance(parsed, dict):
        return None, JSONResponse({"error": "JSON object expected"}, status_code=400)
    return parsed, None


def _comm_snapshot(server: Any) -> dict[str, Any]:
    """サーバー上の通信状態と実行中/待機中ジョブを集約する。"""
    probe = getattr(server, "_workspace_comm_probe", None)
    if callable(probe):
        probed = probe()
        if isinstance(probed, dict):
            return probed

    scan_in_progress = bool(getattr(server, "scan_in_progress", False))
    scan_req_ev = getattr(server, "scan_request_event", None)
    scan_queued = bool(scan_req_ev is not None and scan_req_ev.is_set() and not scan_in_progress)
    api_status = str(getattr(server, "api_scan_status", "idle") or "idle").lower()
    aborting = api_status == "aborting"

    manual_running = False
    manual_sess = getattr(server, "manual_crawl_session", None)
    if manual_sess is not None:
        try:
            st = manual_sess.status()
            manual_running = bool(isinstance(st, dict) and st.get("running"))
        except Exception:
            return {
                "state": "unknown",
                "active_communication": "unknown",
                "pending_jobs": None,
                "running_job": None,
                "reason": "手動巡回の状態を取得できないため通信状態が不明です。",
            }

    exp_mgr = getattr(server, "_workspace_exploration_manager", None)
    exp_active, exp_job = exp_mgr.has_active_network_exploration() if exp_mgr is not None else (False, None)

    active_comm = scan_in_progress or manual_running or exp_active
    pending_jobs = (1 if scan_queued else 0) + (1 if aborting else 0)
    if scan_in_progress:
        running_job = {
            "kind": "scan",
            # 画面へ出す ID は 1 つ。Hybrid の偵察中は current_scan_id が偵察の出力先になる。
            "id": str(getattr(server, "reserved_scan_id", "") or getattr(server, "current_scan_id", "")
                      or getattr(server, "api_scan_id", "") or ""),
            "status": api_status,
            "target": str(getattr(server, "api_target", "") or ""),
        }
    elif scan_queued:
        running_job = {
            "kind": "scan_pending",
            "id": str(getattr(server, "api_scan_id", "") or ""),
            "status": "pending",
            "target": str(getattr(server, "api_target", "") or ""),
        }
    elif exp_active and exp_job is not None:
        running_job = exp_job
    elif manual_running:
        running_job = {
            "kind": "manual_crawl",
            "id": "manual-crawl",
            "status": "running",
            "target": "",
        }
    else:
        running_job = None

    if aborting:
        state = "stopping"
    elif active_comm:
        state = "active"
    elif pending_jobs > 0:
        state = "pending"
    else:
        state = "idle"

    return {
        "state": state,
        "active_communication": active_comm,
        "pending_jobs": pending_jobs,
        "running_job": running_job,
        "reason": "",
    }


def _effective_llm_cfg(server: Any) -> dict[str, Any]:
    cfg = dict(getattr(server, "llm_cfg", None) or {})
    defaults = getattr(server, "default_scan_cfg", None) or {}
    if "provider" not in cfg and isinstance(defaults, dict) and defaults.get("llm"):
        cfg["provider"] = defaults.get("llm")
    for key in ("llm_send_policy", "allow_external_llm", "allowed_llm_endpoints", "openai_base_url"):
        if key not in cfg and isinstance(defaults, dict) and key in defaults:
            cfg[key] = defaults[key]
    return cfg


def _workspace_defaults(server: Any) -> dict[str, Any]:
    raw = getattr(server, "workspace_cfg", None)
    return load_workspace_config({"workspace": raw} if isinstance(raw, dict) else None)


def _exploration_flag_enabled(server: Any) -> bool:
    defaults = getattr(server, "default_scan_cfg", None) or {}
    toggles = defaults.get("toggles") if isinstance(defaults, dict) else {}
    return bool(isinstance(toggles, dict) and toggles.get("exploration_only_profile", False))


def _sasori_crawl_flag_enabled(server: Any) -> bool:
    defaults = getattr(server, "default_scan_cfg", None) or {}
    toggles = defaults.get("toggles") if isinstance(defaults, dict) else {}
    return bool(isinstance(toggles, dict) and toggles.get("sasori_crawl", False))


def _sasori_required_flag_enabled(server: Any) -> bool:
    defaults = getattr(server, "default_scan_cfg", None) or {}
    toggles = defaults.get("toggles") if isinstance(defaults, dict) else {}
    return bool(isinstance(toggles, dict) and toggles.get("sasori_required", False))


def _store_for(server: Any) -> AssessmentWorkspaceStore:
    store = getattr(server, "_workspace_store", None)
    if store is None:
        store = AssessmentWorkspaceStore(defaults=_workspace_defaults(server))
        server._workspace_store = store
    return store


def _notification_store_for(server: Any) -> AssessmentNotificationStore:
    store = getattr(server, "_workspace_notification_store", None)
    if store is None:
        store = AssessmentNotificationStore()
        server._workspace_notification_store = store
    return store


def _exploration_manager_for(server: Any) -> WorkspaceExplorationManager:
    mgr = getattr(server, "_workspace_exploration_manager", None)
    if mgr is None:
        mgr = WorkspaceExplorationManager(server)
        server._workspace_exploration_manager = mgr
    return mgr


def _observation_enabled(server: Any) -> bool:
    pipeline = getattr(server, "observation_pipeline", None)
    if pipeline is not None and hasattr(pipeline, "config"):
        return bool(getattr(pipeline.config, "enabled", False))
    defaults = getattr(server, "default_scan_cfg", None) or {}
    toggles = defaults.get("toggles") if isinstance(defaults, dict) else {}
    return bool(isinstance(toggles, dict) and toggles.get("passive_observation", False))


def _analysis_status_summary(server: Any, llm_cfg: Mapping[str, Any]) -> dict[str, Any]:
    gov = evaluate_llm_governance(llm_cfg)
    rt = getattr(server, "advisor_runtime", None) or getattr(server, "context_chat_runtime", None) or getattr(server, "_context_chat_runtime_auto", None)
    running = 0
    queued = 0
    if rt is not None and hasattr(rt, "snapshot"):
        try:
            snap = rt.snapshot()
            running = int(snap.get("running", 0) or 0)
            queued = int(snap.get("queued", 0) or 0)
        except Exception:
            pass
    if not gov["llm_enabled"]:
        state = "degraded"
        label = "縮退（LLM 無効・基本操作可）"
    elif not gov["external_consent_allowed"]:
        state = "policy_blocked"
        label = "送信ポリシー制限中"
    elif running > 0 or queued > 0:
        state = "running"
        label = f"分析中（実行 {running} / 待機 {queued}）"
    else:
        state = "idle"
        label = "待機中（手動分析・質問可能）"
    return {
        "state": state,
        "label": label,
        "running": running,
        "queued": queued,
        "llm_enabled": gov["llm_enabled"],
    }


def _backend_status(server: Any, scopes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """未実装・権限不足・データなしの理由を明示する（UI が先に進めるようにする）。"""
    has_auth = bool(getattr(server, "auth_token", ""))
    has_scans = len(scopes) > 0
    exp_flag = _exploration_flag_enabled(server)
    return {
        "assessment_memory": {
            "available": has_auth,
            "status": "available" if has_auth else "insufficient_permission",
            "reason": "" if has_auth else "権限不足: サーバー認証トークン設定時のみ Assessment Memory へ永続保存できます。",
        },
        "exploration_launcher": {
            "available": True,
            "status": "available" if exp_flag else "insufficient_permission",
            "reason": (
                "探索専用プロファイル（5 方式）の開始・停止を利用できます。"
                if exp_flag
                else "権限不足: 能動探索方式の開始には features.exploration_only_profile が必要です（手動観測は利用可能）。"
            ),
        },
        "direct_request_replay": {
            "available": False,
            "status": "not_implemented",
            "reason": "未実装: コパイロットや通知からの直接リクエスト送信・リプレイは提供していません（読取専用）。",
        },
        "copilot_content": {
            "available": True,
            "status": "readonly_frame",
            "reason": "読取専用コパイロット（コンテキストチャット・Advisor カード・Assessment Memory・通知連携・対象通信なし）。",
        },
        "scan_data": {
            "available": has_scans,
            "status": "available" if has_scans else "no_data",
            "reason": "" if has_scans else "データなし: 保存済みスキャンまたは観測データがまだありません。",
        },
    }


def _extract_urls(value: Any) -> list[str]:
    if isinstance(value, str):
        items = [line.strip() for line in value.replace(",", "\n").splitlines() if line.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(x).strip() for x in value if isinstance(x, str) and str(x).strip()]
    else:
        return []
    return [u for u in items if u.startswith("http://") or u.startswith("https://")]


def _read_scan_stored_config(server: Any, scan_id: str) -> dict[str, Any] | None:
    if not scan_id or not hasattr(server, "_scan_dir"):
        return None
    d = server._scan_dir(scan_id)
    if not d or not d.is_dir():
        return None
    cfg_file = d / "scan_config.json"
    if cfg_file.is_file():
        try:
            raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                inner = raw.get("config")
                # 保存値は画面が送り返した伏せ字のことがある。
                return restore_stored_config_urls(
                    inner if isinstance(inner, dict) else raw,
                    getattr(server, "default_scan_cfg", None) or {},
                )
        except Exception:
            pass
    ev_file = d / "evidence.json"
    if ev_file.is_file():
        try:
            ev = json.loads(ev_file.read_text(encoding="utf-8"))
            if isinstance(ev, dict):
                return {
                    "url": ev.get("target", ""),
                    "mode": ev.get("mode", "normal"),
                    "assessment_id": ev.get("assessment_id", "default"),
                }
        except Exception:
            pass
    return None


_STORED_USERINFO = re.compile(r"(?<=//)__redacted\d*__@")


def _assessment_scans(server: Any, assessment_id: str):
    """Assessment に属する保存済みスキャンの ``(scan_id, 一覧の項目, 保存設定)``。"""
    scopes = server._list_context_chat_scopes() if hasattr(server, "_list_context_chat_scopes") else []
    for item in scopes:
        if isinstance(item, dict) and str(item.get("assessment_id") or "default") == assessment_id:
            sid = str(item.get("scan_id") or "").strip()
            yield sid, item, _read_scan_stored_config(server, sid) or {}


def _has_unknown_exclusion(stored: dict) -> bool:
    return has_config_mark(json.dumps(stored.get("exclude_urls") or ""))


def _scope_refusal_reason(server: Any, assessment_id: str) -> str:
    """スコープを作れなかった理由のうち、「未設定」ではないもの。"""
    for sid, _item, stored in _assessment_scans(server, assessment_id):
        if _has_unknown_exclusion(stored):
            return (f"除外 URL の範囲が分からない保存済みスキャン（{sid}）があるため、探索しません。"
                    "除外が伏せ字で保存されています。そのスキャンを削除してください。")
    return ""


def _resolve_server_scope_policy(server: Any, assessment_id: str) -> tuple[ScopePolicy | None, str]:
    """サーバー側の設定・保存済み Assessment スキャンだけから ScopePolicy を構築する。

    リクエスト本文の自己申告 URL は一切信用しない。サーバーレベルのホスト許可/拒否ルール
    （_scope_error）も通過させる。
    """
    target_urls: list[str] = []
    access_urls: list[str] = []
    exclude_urls: list[str] = []

    for _sid, item, stored in _assessment_scans(server, assessment_id):
        # 範囲の分からない除外が残るスキャンがあれば、除外を落として広げずに探索を拒否する。
        if _has_unknown_exclusion(stored):
            return None, ""
        for u in _extract_urls(stored.get("url")) + _extract_urls(item.get("target")):
            target_urls.append(u)
        target_urls.extend(_extract_urls(stored.get("target_urls")))
        access_urls.extend(_extract_urls(stored.get("access_urls")))
        exclude_urls.extend(_extract_urls(stored.get("exclude_urls")))

    # サーバーの既定設定は default Assessment のスコープ。他の Assessment の探索へ持ち込まない。
    defaults = getattr(server, "default_scan_cfg", None) or {}
    if isinstance(defaults, dict) and assessment_id == "default":
        target_urls.extend(_extract_urls(defaults.get("url")))
        target_urls.extend(_extract_urls(defaults.get("target_urls")))
        access_urls.extend(_extract_urls(defaults.get("access_urls")))
        exclude_urls.extend(_extract_urls(defaults.get("exclude_urls")))

    active_cfg = getattr(server, "_scan_config", None) or {}
    if isinstance(active_cfg, dict) and str(active_cfg.get("assessment_id") or "default") == assessment_id:
        target_urls.extend(_extract_urls(active_cfg.get("url")))
        target_urls.extend(_extract_urls(active_cfg.get("target_urls")))
        access_urls.extend(_extract_urls(active_cfg.get("access_urls")))
        exclude_urls.extend(_extract_urls(active_cfg.get("exclude_urls")))

    # 重複除去しつつサーバー側ホスト制限（_scope_error）に違反する URL を除外
    scope_checker = getattr(server, "_scope_error", None)
    clean_targets: list[str] = []
    # userinfo だけが伏せ字なら、外してもホストは変わらない。
    target_urls = [_STORED_USERINFO.sub("", u) for u in target_urls]
    access_urls = [_STORED_USERINFO.sub("", u) for u in access_urls]
    for u in dict.fromkeys(target_urls):
        if has_config_mark(u) or (callable(scope_checker) and scope_checker(u)):
            continue
        clean_targets.append(u)
    clean_access: list[str] = []
    for u in dict.fromkeys(access_urls):
        if has_config_mark(u) or (callable(scope_checker) and scope_checker(u)):
            continue
        clean_access.append(u)
    clean_exclude = list(dict.fromkeys(exclude_urls))

    if not clean_targets and not clean_access:
        return None, ""

    policy = ScopePolicy(
        target_urls=tuple(clean_targets),
        access_urls=tuple(clean_access),
        exclude_urls=tuple(clean_exclude),
    )
    fingerprint_src = json.dumps(
        {"t": clean_targets, "a": clean_access, "e": clean_exclude},
        sort_keys=True,
    )
    fingerprint = hashlib.sha256(fingerprint_src.encode("utf-8")).hexdigest()[:16]
    return policy, fingerprint


def _list_migration_sources(server: Any, assessment_id: str, scoped_scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """ユーザーの実際のダッシュボード設定と保存済みスキャン履歴から移行プレビュー対象を列挙する。"""
    defaults = getattr(server, "default_scan_cfg", None) or {}
    default_mode = str(defaults.get("mode") or ("hybrid" if defaults.get("hybrid_mode") else ("agent" if defaults.get("agent_mode") else "normal")))
    sources: list[dict[str, Any]] = [
        {
            "source_id": "current_config",
            "label": f"現在のダッシュボード設定（mode: {default_mode}）",
            "kind": "current_config",
            "legacy_mode": default_mode,
        }
    ]
    for item in scoped_scans:
        sid = str(item.get("scan_id") or "").strip()
        if not sid:
            continue
        stored = _read_scan_stored_config(server, sid)
        if stored is None:
            continue
        mode = str(stored.get("mode") or ("hybrid" if stored.get("hybrid_mode") else ("agent" if stored.get("agent_mode") else "normal")))
        target = redact_workspace_state(str(item.get("target") or stored.get("url") or ""))
        sources.append({
            "source_id": f"scan:{sid}",
            "label": f"スキャン {sid}（{mode} / {target or '対象未記録'}）",
            "kind": "scan",
            "scan_id": sid,
            "legacy_mode": mode,
        })
    return sources


def _load_migration_source_config(
    server: Any,
    assessment_id: str,
    source_id: str,
) -> tuple[dict[str, Any] | None, str]:
    """source_id から実設定を解決し、(config_dict, original_source_ref) を返す。"""
    sid = str(source_id or "").strip()
    if sid == "current_config":
        defaults = getattr(server, "default_scan_cfg", None) or {}
        cfg = dict(defaults) if isinstance(defaults, dict) else {}
        if "mode" not in cfg:
            cfg["mode"] = "normal"
        return cfg, "current_config"
    if sid.startswith("scan:"):
        scan_id = sid[5:].strip()
        scopes = server._list_context_chat_scopes() if hasattr(server, "_list_context_chat_scopes") else []
        match = next(
            (
                item for item in scopes
                if isinstance(item, dict)
                and str(item.get("scan_id") or "") == scan_id
                and str(item.get("assessment_id") or "default") == assessment_id
            ),
            None,
        )
        if match is None:
            return None, ""
        stored = _read_scan_stored_config(server, scan_id)
        if stored is None:
            return None, ""
        return stored, f"scan:{scan_id}"
    return None, ""


def register_workspace_routes(app: Any, server: Any) -> None:
    """MonitorServer の FastAPI app へ共通ワークスペース API を登録する。"""

    @app.on_event("shutdown")
    async def shutdown_workspace_exploration():
        manager = getattr(server, "_workspace_exploration_manager", None)
        if manager is not None:
            await manager.stop_all()

    @app.get("/api/v1/workspace/descriptor")
    async def api_workspace_descriptor(assessment_id: str = "default", scan_id: str = ""):
        try:
            safe_aid = safe_assessment_id(assessment_id)
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        principal = principal_digest(getattr(server, "auth_token", ""))
        store = _store_for(server)
        scopes = (
            await asyncio.to_thread(server._list_context_chat_scopes)
            if hasattr(server, "_list_context_chat_scopes")
            else []
        )
        assessment_ids = list(dict.fromkeys(["default"] + [
            str(item.get("assessment_id") or "default") for item in scopes if isinstance(item, dict)
        ]))
        if safe_aid not in assessment_ids:
            assessment_ids.append(safe_aid)

        comm = _comm_snapshot(server)
        scope_state = store.get_scope_state(principal, safe_aid)
        descriptor = build_workspace_descriptor(
            llm_cfg=_effective_llm_cfg(server),
            exploration_only_enabled=_exploration_flag_enabled(server),
        )
        scoped_scans = [
            item for item in scopes
            if isinstance(item, dict) and str(item.get("assessment_id") or "default") == safe_aid
        ]
        selected_scan = None
        if scan_id:
            selected_scan = next((s for s in scoped_scans if s.get("scan_id") == scan_id), None)
        if selected_scan is None and scoped_scans:
            selected_scan = scoped_scans[0]

        effective_perms = combine_permissions_non_additive(
            scope_state["current_view"],
            scope_state["current_assistance"],
            granted_profile=scope_state.get("current_profile", ExecutionProfile.ADVISOR.value),
        )
        origin_scan_id = scan_id or (selected_scan.get("scan_id") if isinstance(selected_scan, dict) else "")
        origin_results = (
            store.get_origin_results(principal=principal, assessment_id=safe_aid, scan_id=origin_scan_id)
            if origin_scan_id
            else []
        )
        unbound_origin_summary = store.get_unbound_summary(
            principal=principal,
            scan_id=scan_id.strip(),
        )
        llm_cfg = _effective_llm_cfg(server)
        notif_store = _notification_store_for(server)
        read_ids, notif_prefs = notif_store.get_state(principal, safe_aid)
        # ファイル読取とサニタイズはイベントループ外で行う（結果は mtime/サイズ単位でキャッシュ）。
        all_notifs, notif_meta = await asyncio.to_thread(collect_assessment_notifications_with_meta, server, safe_aid)
        unread_count = sum(1 for item in all_notifs if item["id"] not in read_ids)

        migration_sources = await asyncio.to_thread(_list_migration_sources, server, safe_aid, scoped_scans)
        backend_status = await asyncio.to_thread(_backend_status, server, scoped_scans)

        return JSONResponse({
            **descriptor,
            "workspace_defaults": _workspace_defaults(server),
            "principal_id": principal,
            "authenticated": bool(getattr(server, "auth_token", "")),
            "assessment_id": safe_aid,
            "assessments": assessment_ids,
            "scans_in_assessment": scoped_scans,
            "active_target": (selected_scan.get("target") if isinstance(selected_scan, dict) else "") or (
                getattr(server, "api_target", "") if safe_aid == "default" else ""
            ) or "",
            "communication": comm,
            "observation_enabled": _observation_enabled(server),
            "analysis_status": _analysis_status_summary(server, llm_cfg),
            "notifications_summary": {
                "total": int(notif_meta.get("total", len(all_notifs))),
                "truncated": bool(notif_meta.get("truncated")),
                "unread": unread_count,
                "frequency": notif_prefs.get("frequency", "immediate"),
            },
            "scope_state": scope_state,
            "effective_permissions": effective_perms,
            "migration_sources": migration_sources,
            "origin_results": origin_results,
            "unbound_origin_summary": unbound_origin_summary,
            "backend_status": backend_status,
        })

    @app.post("/api/v1/workspace/stop")
    async def api_workspace_stop(request: Request):
        """共通ヘッダーの停止操作。実行中スキャンと手動巡回を停止し、残処理を確認する。"""
        _body, err_resp = await _parse_strict_json_object(request, allow_empty=True)
        if err_resp is not None:
            return err_resp
        stop_error = ""
        stop_requested = False

        stop_timeout = _stop_timeout_seconds(server)
        stopper = getattr(server, "_workspace_stop_hook", None)
        if callable(stopper):
            try:
                res = stopper()
                if hasattr(res, "__await__"):
                    res = await asyncio.wait_for(res, timeout=stop_timeout)
                if isinstance(res, dict) and not res.get("ok", True):
                    raw_err = _redact_stop_reason(str(res.get("error") or ""))
                    stop_error = raw_err if raw_err else "停止処理が拒否されました。"
                else:
                    stop_requested = True
            except Exception as exc:
                stop_error = _format_stop_exception(exc)
        else:
            try:
                if hasattr(server, "abort_is_accepted") and server.abort_is_accepted():
                    server.request_abort()
                    server.api_scan_status = "aborting"
                    stop_requested = True
                    if hasattr(server, "_audit"):
                        server._audit("workspace_stop", server._client_ip(request), getattr(server, "current_scan_id", ""))
                manual_sess = getattr(server, "manual_crawl_session", None)
                if manual_sess is not None:
                    st = manual_sess.status()
                    if isinstance(st, dict) and st.get("running"):
                        await asyncio.wait_for(manual_sess.stop(), timeout=stop_timeout)
                        stop_requested = True
                exp_mgr = getattr(server, "_workspace_exploration_manager", None)
                if exp_mgr is not None:
                    exp_active, _ = exp_mgr.has_active_network_exploration()
                    if exp_active:
                        await asyncio.wait_for(exp_mgr.stop_all(), timeout=stop_timeout)
                        stop_requested = True
            except Exception as exc:
                stop_error = _format_stop_exception(exc)

        comm = _comm_snapshot(server)
        if stop_error:
            return JSONResponse({
                "ok": False,
                "stopped": False,
                "status": "failed",
                "active_communication": comm["active_communication"],
                "pending_jobs": comm["pending_jobs"],
                "reason": f"通信停止に失敗しました: {stop_error}",
                "auto_resume": False,
            }, status_code=500)

        if comm["active_communication"] == "unknown" or comm["pending_jobs"] is None:
            return JSONResponse({
                "ok": False,
                "stopped": False,
                "status": "unknown",
                "active_communication": comm["active_communication"],
                "pending_jobs": comm["pending_jobs"],
                "reason": comm.get("reason") or "停止後の通信状態を確認できませんでした。",
                "auto_resume": False,
            }, status_code=409)

        still_busy = bool(comm["active_communication"]) or int(comm["pending_jobs"]) > 0
        if still_busy:
            return JSONResponse({
                "ok": True,
                "stopped": False,
                "status": "stopping",
                "active_communication": comm["active_communication"],
                "pending_jobs": comm["pending_jobs"],
                "reason": "停止を要求しましたが、実行中または待機中の処理がまだ終了していません。",
                "auto_resume": False,
            }, status_code=202)

        return JSONResponse({
            "ok": True,
            "stopped": True,
            "status": "stopped" if stop_requested else "idle",
            "active_communication": False,
            "pending_jobs": 0,
            "reason": "追加通信を停止し、待機中ジョブが無いことを確認しました。" if stop_requested else "通信中の処理はありません。",
            "auto_resume": False,
        })

    @app.post("/api/v1/workspace/transition")
    async def api_workspace_transition(request: Request):
        """作業ビュー・支援方式の遷移を評価し、安全制約（停止確認・サーバー側スコープとnonce権限再検証）を強制する。"""
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        principal = principal_digest(getattr(server, "auth_token", ""))
        store = _store_for(server)
        scope_state = store.get_scope_state(principal, safe_aid)

        from_view = str(body.get("from_view") or scope_state["current_view"])
        to_view = str(body.get("to_view") or from_view)
        from_assistance = str(body.get("from_assistance") or scope_state["current_assistance"])
        to_assistance = body.get("to_assistance")
        if to_assistance is not None:
            to_assistance = str(to_assistance)

        request_stop = bool(body.get("request_stop", False))
        stop_error = ""
        stop_confirmed = False

        if to_view in PASSIVE_WORK_VIEWS and request_stop:
            stop_timeout = _stop_timeout_seconds(server)
            stopper = getattr(server, "_workspace_stop_hook", None)
            if callable(stopper):
                try:
                    res = stopper()
                    if hasattr(res, "__await__"):
                        res = await asyncio.wait_for(res, timeout=stop_timeout)
                    if isinstance(res, dict) and not res.get("ok", True):
                        raw_err = _redact_stop_reason(str(res.get("error") or ""))
                        stop_error = raw_err if raw_err else "停止に失敗しました。"
                    else:
                        stop_confirmed = True
                except Exception as exc:
                    stop_error = _format_stop_exception(exc)
            else:
                try:
                    if hasattr(server, "abort_is_accepted") and server.abort_is_accepted():
                        server.request_abort()
                        server.api_scan_status = "aborting"
                    manual_sess = getattr(server, "manual_crawl_session", None)
                    if manual_sess is not None:
                        st = manual_sess.status()
                        if isinstance(st, dict) and st.get("running"):
                            await asyncio.wait_for(manual_sess.stop(), timeout=stop_timeout)
                    exp_mgr = getattr(server, "_workspace_exploration_manager", None)
                    if exp_mgr is not None:
                        await asyncio.wait_for(exp_mgr.stop_all(), timeout=stop_timeout)
                    stop_confirmed = True
                except Exception as exc:
                    stop_error = _format_stop_exception(exc)

        comm = _comm_snapshot(server)
        actually_stopped = (
            stop_confirmed
            and not stop_error
            and comm["active_communication"] is False
            and comm["pending_jobs"] == 0
        )

        requested_profile_change = body.get("requested_profile_change")
        if requested_profile_change is not None:
            requested_profile_change = str(requested_profile_change)

        current_profile = scope_state.get("current_profile", ExecutionProfile.ADVISOR.value)
        scope_policy: ScopePolicy | None = None
        scope_fingerprint = ""
        confirmed_by_server_token = False

        if requested_profile_change is not None and requested_profile_change != current_profile:
            # スコープは常にサーバー側の設定・保存済み Assessment から解決（リクエスト本文は使わない）
            scope_policy, scope_fingerprint = await asyncio.to_thread(_resolve_server_scope_policy, server, safe_aid)
            is_downgrade = False
            try:
                is_downgrade = is_privilege_downgrade(
                    parse_execution_profile(current_profile, default=ExecutionProfile.ADVISOR),
                    parse_execution_profile(requested_profile_change),
                )
            except ValueError:
                is_downgrade = False

            if not is_downgrade:
                # 権限昇格はクライアントの boolean ではなく、サーバー発行の単回 nonce トークンで検証
                raw_token = body.get("confirmation_token")
                if isinstance(raw_token, str) and raw_token.strip():
                    next_assist = from_assistance if to_assistance is None else to_assistance
                    confirmed_by_server_token = store.consume_confirmation_token(
                        principal,
                        safe_aid,
                        raw_token.strip(),
                        from_profile=current_profile,
                        to_profile=requested_profile_change,
                        to_view=to_view,
                        to_assistance=next_assist,
                        scope_fingerprint=scope_fingerprint,
                    )

        evaluation = evaluate_view_transition(
            from_view=from_view,
            to_view=to_view,
            from_assistance=from_assistance,
            to_assistance=to_assistance,
            active_communication=comm["active_communication"],
            pending_jobs_count=comm["pending_jobs"],
            stop_confirmed=actually_stopped,
            stop_error=stop_error,
            requested_profile_change=requested_profile_change,
            current_profile=current_profile,
            user_confirmed_permission=confirmed_by_server_token,
            scope_policy=scope_policy,
            llm_cfg=_effective_llm_cfg(server),
            exploration_only_enabled=_exploration_flag_enabled(server),
        )

        # 遷移元ビューの状態保存（機密除去・有限値とサイズ上限検証済み）
        saved_state = body.get("save_view_state")
        if isinstance(saved_state, dict) and from_view in ("observe", "explore", "inspect", "review"):
            try:
                store.save_view_state(principal, safe_aid, from_view, saved_state)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)

        issued_token = ""
        if evaluation.requires_confirmation and requested_profile_change is not None:
            next_assist = from_assistance if to_assistance is None else to_assistance
            issued_token = store.issue_confirmation_token(
                principal,
                safe_aid,
                from_profile=current_profile,
                to_profile=requested_profile_change,
                to_view=to_view,
                to_assistance=next_assist,
                scope_fingerprint=scope_fingerprint,
            )

        if evaluation.transitioned:
            next_profile = (
                requested_profile_change
                if requested_profile_change is not None
                else current_profile
            )
            scope_state = store.set_active_mode(
                principal,
                safe_aid,
                work_view=evaluation.effective_view,
                assistance_mode=evaluation.effective_assistance,
                profile=next_profile,
            )

        effective_perms = combine_permissions_non_additive(
            scope_state["current_view"],
            scope_state["current_assistance"],
            granted_profile=scope_state.get("current_profile", ExecutionProfile.ADVISOR.value),
        )

        http_status = 200 if evaluation.transitioned else (409 if evaluation.status == "held" else 403)
        response_payload: dict[str, Any] = {
            **evaluation.to_dict(),
            **({"reason": refusal} if scope_policy is None
               and evaluation.reason_code == DenialReason.UNCONFIGURED_SCOPE.value
               and (refusal := _scope_refusal_reason(server, safe_aid)) else {}),
            "assessment_id": safe_aid,
            "principal_id": principal,
            "communication": comm,
            "scope_state": scope_state,
            "effective_permissions": effective_perms,
            "restored_view_state": scope_state.get("views", {}).get(evaluation.effective_view),
        }
        if issued_token:
            response_payload["confirmation_token"] = issued_token
        return JSONResponse(response_payload, status_code=http_status)

    @app.post("/api/v1/workspace/view-state")
    async def api_workspace_view_state(request: Request):
        """同一 Assessment 内で作業ビューの選択・絞り込み・スクロール・共有ノートを保存する。"""
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
            view_id = str(body.get("view_id") or "")
            state = body.get("state")
            if not isinstance(state, dict):
                raise ValueError("state must be an object")
            principal = principal_digest(getattr(server, "auth_token", ""))
            store = _store_for(server)
            saved = store.save_view_state(principal, safe_aid, view_id, state)
            scope_state = store.get_scope_state(principal, safe_aid)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({
            "ok": True,
            "assessment_id": safe_aid,
            "view_id": view_id,
            "state": saved,
            "shared_notes": scope_state.get("shared_notes", ""),
        })

    @app.post("/api/v1/workspace/migration-preview")
    async def api_workspace_migration_preview(request: Request):
        """実設定または保存済みスキャン履歴から非破壊移行プレビューを返す（旧データを上書きしない）。"""
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        source_id = body.get("source_id")
        if isinstance(source_id, str) and source_id.strip():
            raw_cfg, original_ref = await asyncio.to_thread(_load_migration_source_config, server, safe_aid, source_id.strip())
            if raw_cfg is None:
                return JSONResponse({"error": "指定された移行元設定またはスキャンが見つかりません。"}, status_code=404)
            preview = preview_workspace_migration(raw_cfg, original_source_ref=original_ref)
            return JSONResponse(preview, status_code=200)

        raw_cfg = body.get("config", body)
        preview = preview_workspace_migration(raw_cfg, original_source_ref="")
        return JSONResponse(preview, status_code=200)

    @app.post("/api/v1/workspace/migration-apply")
    async def api_workspace_migration_apply(request: Request):
        """移行プレビューの表示状態のみを適用し、元の設定・履歴は上書きせずロールバック情報を保存する。"""
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        source_id = str(body.get("source_id") or "").strip()
        if not source_id:
            return JSONResponse({"error": "source_id が必要です。"}, status_code=400)

        raw_cfg, original_ref = await asyncio.to_thread(_load_migration_source_config, server, safe_aid, source_id)
        if raw_cfg is None:
            return JSONResponse({"error": "指定された移行元設定またはスキャンが見つかりません。"}, status_code=404)

        preview = preview_workspace_migration(raw_cfg, original_source_ref=original_ref)
        if not preview.get("executable") or not isinstance(preview.get("display_state"), dict):
            return JSONResponse(preview, status_code=422)

        target_view = preview["display_state"]["work_view"]
        target_assist = preview["display_state"]["assistance_mode"]
        # LLM が無効な場合などは利用可能な支援方式へフォールバックせず再確認できるよう、
        # 許可組み合わせのみ確認する（手動/ルールベースならそのまま適用可能）
        descriptor = build_workspace_descriptor(
            llm_cfg=_effective_llm_cfg(server),
            exploration_only_enabled=_exploration_flag_enabled(server),
        )
        combo = descriptor["combinations"].get(target_view, {}).get(target_assist, {})
        if not combo.get("allowed", False):
            target_assist = "rule_based"

        principal = principal_digest(getattr(server, "auth_token", ""))
        store = _store_for(server)
        scope_state = store.apply_migration(
            principal,
            safe_aid,
            target_view=target_view,
            target_assistance=target_assist,
            original_source_ref=original_ref,
            legacy_mode=str(preview.get("legacy_mode") or "normal"),
        )
        return JSONResponse({
            "applied": True,
            "overwrites_legacy": False,
            "rollback_available": True,
            "original_source_ref": original_ref,
            "scope_state": scope_state,
            "effective_permissions": combine_permissions_non_additive(
                scope_state["current_view"],
                scope_state["current_assistance"],
                granted_profile=scope_state.get("current_profile", ExecutionProfile.ADVISOR.value),
            ),
        })

    @app.post("/api/v1/workspace/migration-rollback")
    async def api_workspace_migration_rollback(request: Request):
        """適用済みの移行表示状態を元へ戻す（元の実行設定・履歴は終始不変）。"""
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        principal = principal_digest(getattr(server, "auth_token", ""))
        store = _store_for(server)
        ok, scope_state, record = store.rollback_migration(principal, safe_aid)
        if not ok:
            return JSONResponse({
                "rolled_back": False,
                "error": "切り戻し対象の移行適用履歴がありません。",
                "scope_state": scope_state,
            }, status_code=409)
        return JSONResponse({
            "rolled_back": True,
            "original_execution_preserved": True,
            "original_source_ref": record.get("original_source_ref", "") if record else "",
            "scope_state": scope_state,
            "effective_permissions": combine_permissions_non_additive(
                scope_state["current_view"],
                scope_state["current_assistance"],
                granted_profile=scope_state.get("current_profile", ExecutionProfile.ADVISOR.value),
            ),
        })

    # ── Advisor 通知 API（Assessment 隔離・読取専用・対象通信ゼロ） ─────────

    @app.get("/api/v1/workspace/notifications")
    async def api_workspace_notifications(
        assessment_id: str = "default",
        scan_id: str = "",
        source: str = "",
        min_severity: str = "",
        unread_only: str = "",
        limit: int = 50,
        offset: int = 0,
    ):
        try:
            safe_aid = safe_assessment_id(assessment_id)
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        principal = principal_digest(getattr(server, "auth_token", ""))
        notif_store = _notification_store_for(server)
        read_ids, prefs = notif_store.get_state(principal, safe_aid)
        all_items, source_meta = await asyncio.to_thread(
            collect_assessment_notifications_with_meta, server, safe_aid, scan_id=scan_id.strip())

        eff_source = source.strip().lower() if source.strip() else prefs["source_filter"]
        eff_sev = min_severity.strip().lower() if min_severity.strip() else prefs["min_severity"]
        eff_unread = (
            unread_only.strip().lower() in {"1", "true", "yes"}
            if unread_only.strip()
            else bool(prefs["unread_only"])
        )
        filtered = filter_notifications(
            all_items,
            read_ids=read_ids,
            source=eff_source,
            min_severity=eff_sev,
            unread_only=eff_unread,
        )
        unread_total = sum(1 for item in all_items if item["id"] not in read_ids)
        omitted = int(source_meta.get("omitted_by_cap", 0))
        rows_not_read = int(source_meta.get("source_rows_not_read", 0))
        remaining = max(0, len(filtered) - offset - limit)
        if not all_items:
            reason = "データなし: この Assessment の受動アラートや分析通知はまだありません。"
        elif source_meta.get("truncated"):
            reason = (f"上限のため一部を表示できません: 読み取り対象外 {rows_not_read} 行、"
                      f"件数上限（{MAX_NOTIFICATIONS_PER_ASSESSMENT} 件）を超えた {omitted} 件。")
        else:
            reason = ""
        return JSONResponse({
            "assessment_id": safe_aid,
            "scan_id": scan_id.strip(),
            "status": "available" if all_items else "no_data",
            "reason": reason,
            "notifications": filtered[offset:offset + limit],
            "has_more": remaining > 0,
            "next_offset": offset + limit if remaining > 0 else None,
            "not_shown": remaining + omitted,
            "omitted_by_cap": omitted,
            "source_rows_not_read": rows_not_read,
            "source_truncated": bool(source_meta.get("truncated")),
            "delivery": notif_store.delivery(principal, safe_aid, filtered),
            "total": int(source_meta.get("total", len(all_items))),
            "unread_count": unread_total,
            "unread_count_is_lower_bound": bool(source_meta.get("truncated")),
            "preferences": prefs,
            "read_only": True,
            "triggers_network": False,
        })

    @app.post("/api/v1/workspace/notifications/read")
    async def api_workspace_notifications_read(request: Request):
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)

        principal = principal_digest(getattr(server, "auth_token", ""))
        notif_store = _notification_store_for(server)
        ids_to_mark: list[str] = []
        if body.get("all") is True:
            all_items = await asyncio.to_thread(collect_assessment_notifications_from_server, server, safe_aid)
            ids_to_mark = [item["id"] for item in all_items]
        else:
            single = str(body.get("notification_id") or "").strip()
            if single:
                ids_to_mark.append(single)
            raw_list = body.get("notification_ids")
            if isinstance(raw_list, list):
                ids_to_mark.extend(str(x).strip() for x in raw_list if isinstance(x, str) and x.strip())
        read_ids = notif_store.mark_read(principal, safe_aid, ids_to_mark)
        return JSONResponse({
            "ok": True,
            "assessment_id": safe_aid,
            "read_ids": read_ids,
            "read_only": True,
            "triggers_network": False,
        })

    @app.post("/api/v1/workspace/notifications/preferences")
    async def api_workspace_notifications_preferences(request: Request):
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
            principal = principal_digest(getattr(server, "auth_token", ""))
            notif_store = _notification_store_for(server)
            prefs = notif_store.update_preferences(principal, safe_aid, body)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({
            "ok": True,
            "assessment_id": safe_aid,
            "preferences": prefs,
            "read_only": True,
            "triggers_network": False,
        })

    # ── 探索開始 API（5 方式・単回トークン確認・サーバー側スコープ・探索グラフ接続） ──

    def _exploration_context(assessment_id: str, scan_id: str, selected_methods: list[str] | None = None, budget: dict[str, int] | None = None):
        principal = principal_digest(getattr(server, "auth_token", ""))
        scope_policy, scope_fp = _resolve_server_scope_policy(server, assessment_id)
        llm_cfg = _effective_llm_cfg(server)
        llm_gov = evaluate_llm_governance(llm_cfg)
        exp_enabled = _exploration_flag_enabled(server)
        defaults = getattr(server, "default_scan_cfg", None) or {}
        manual_sess = getattr(server, "manual_crawl_session", None)
        manual_active = False
        if manual_sess is not None:
            try:
                st = manual_sess.status()
                manual_active = bool(isinstance(st, dict) and st.get("running"))
            except Exception:
                manual_active = False
        storage_state_path = str(defaults.get("storage_state", "") or "") if isinstance(defaults, dict) else ""
        auth_session = summarize_auth_session_status(
            defaults if isinstance(defaults, dict) else {},
            manual_session_active=manual_active,
            storage_state_path=storage_state_path,
        )
        from wscan.sasori_provider import resolve_sasori_dir
        sasori_enabled = _sasori_crawl_flag_enabled(server)
        sasori_dir = resolve_sasori_dir(getattr(server, "_sasori_operator_cfg", None))
        method_evals = evaluate_exploration_methods(
            llm_cfg=llm_cfg,
            exploration_only_enabled=exp_enabled,
            scope_policy=scope_policy,
            auth_session=auth_session,
            browser_runtime_available=True,
            sasori_crawl_enabled=sasori_enabled,
            sasori_dir=sasori_dir,
            scope_reason="" if scope_policy else _scope_refusal_reason(server, assessment_id),
        )
        mgr = _exploration_manager_for(server)
        runtime_states = mgr.get_method_states(principal, assessment_id)
        merged_methods = []
        for ev in method_evals:
            rt = runtime_states.get(ev["id"], {})
            merged_methods.append({
                **ev,
                "state": rt.get("state", "idle") if ev["available"] else "unavailable",
                "started_at": rt.get("started_at"),
                "stopped_at": rt.get("stopped_at"),
                "observed_count": int(rt.get("observed_count", 0) or 0),
                "completeness": rt.get("completeness", ""),
                "completeness_reasons": list(rt.get("completeness_reasons") or []),
                "notes": list(rt.get("notes") or []),
                "last_reason": rt.get("last_reason", ""),
            })
        eff_budget = budget or normalize_exploration_budget(None)
        eff_selected = selected_methods if selected_methods is not None else [
            m["id"] for m in merged_methods if m["available"] and m["id"] == "manual_observation"
        ]
        preflight = build_exploration_preflight_summary(
            assessment_id=assessment_id,
            scan_id=scan_id,
            scope_policy=scope_policy,
            auth_session=auth_session,
            budget=eff_budget,
            selected_methods=eff_selected,
            llm_governance=llm_gov,
        )
        return principal, scope_policy, scope_fp, exp_enabled, llm_gov, merged_methods, preflight

    @app.get("/api/v1/workspace/exploration/status")
    async def api_workspace_exploration_status(assessment_id: str = "default", scan_id: str = ""):
        try:
            safe_aid = safe_assessment_id(assessment_id)
        except ValueError:
            return JSONResponse({"error": "assessment_id が不正です。"}, status_code=400)
        _principal, _policy, _fp, exp_enabled, llm_gov, methods, preflight = await asyncio.to_thread(
            _exploration_context, safe_aid, scan_id.strip()
        )
        return JSONResponse({
            "assessment_id": safe_aid,
            "scan_id": scan_id.strip(),
            "exploration_only_enabled": exp_enabled,
            "llm_governance": llm_gov,
            "methods": methods,
            "preflight": preflight,
            "graph_link": preflight["graph_link"],
        })

    @app.post("/api/v1/workspace/exploration/start")
    async def api_workspace_exploration_start(request: Request):
        body, err_resp = await _parse_strict_json_object(request)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
            budget = normalize_exploration_budget(body.get("budget"))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        raw_methods = body.get("methods")
        if not isinstance(raw_methods, list) or not raw_methods:
            return JSONResponse({"error": "開始する探索方式を 1 つ以上選択してください。"}, status_code=400)
        selected_methods = list(dict.fromkeys(str(m).strip() for m in raw_methods if isinstance(m, str) and m.strip()))
        invalid_methods = [m for m in selected_methods if m not in EXPLORATION_METHODS]
        if invalid_methods or not selected_methods:
            return JSONResponse({"error": f"未対応の探索方式が含まれています: {', '.join(invalid_methods)}"}, status_code=400)

        scan_id = str(body.get("scan_id") or "").strip()
        if scan_id:
            scopes = await asyncio.to_thread(server._list_context_chat_scopes)
            if not any(str(s.get("scan_id")) == scan_id and str(s.get("assessment_id") or "default") == safe_aid for s in scopes):
                return JSONResponse({"error": "この Assessment に属する Scan がありません。"}, status_code=404)
        principal, scope_policy, scope_fp, exp_enabled, _llm_gov, methods, preflight = await asyncio.to_thread(
            _exploration_context, safe_aid, scan_id, selected_methods=selected_methods, budget=budget
        )
        methods_map = {m["id"]: m for m in methods}
        unavailable = [methods_map[m] for m in selected_methods if not methods_map[m]["available"]]
        if any(methods_map[m]["state"] == "running" for m in selected_methods):
            return JSONResponse({"error": "選択方式は実行中です。停止または完了を待ってください。"}, status_code=403)
        if unavailable:
            reasons = " ／ ".join(f"{m['label']}: {m['reason']}" for m in unavailable)
            return JSONResponse({
                "started": False,
                "requires_confirmation": False,
                "error": reasons,
                "unavailable_methods": unavailable,
                "preflight": preflight,
            }, status_code=403)

        if "manual_observation" in selected_methods:
            conflict = _exploration_manager_for(server).manual_observation_conflict(principal, safe_aid)
            if conflict:
                # 前提条件の失敗では確認トークンを消費しない（解消後に同じ確認で再開始できる）。
                return JSONResponse({
                    "started": False,
                    "error": conflict,
                    "reason_code": "manual_observation_owned_by_another_assessment",
                }, status_code=409)

        store = _store_for(server)
        scope_state = store.get_scope_state(principal, safe_aid)
        current_profile = scope_state.get("current_profile", ExecutionProfile.ADVISOR.value)
        m_fp = methods_fingerprint(selected_methods, {**budget, "scan_id": scan_id})
        raw_token = body.get("confirmation_token")
        confirmed = False
        if isinstance(raw_token, str) and raw_token.strip():
            confirmed = store.consume_confirmation_token(
                principal,
                safe_aid,
                raw_token.strip(),
                from_profile=current_profile,
                to_profile=ExecutionProfile.EXPLORATION_ONLY.value,
                to_view="explore",
                to_assistance=m_fp,
                scope_fingerprint=scope_fp,
            )

        if not confirmed:
            token = store.issue_confirmation_token(
                principal,
                safe_aid,
                from_profile=current_profile,
                to_profile=ExecutionProfile.EXPLORATION_ONLY.value,
                to_view="explore",
                to_assistance=m_fp,
                scope_fingerprint=scope_fp,
            )
            labels = "・".join(methods_map[m]["label"] for m in selected_methods)
            return JSONResponse({
                "started": False,
                "requires_confirmation": True,
                "confirmation_token": token,
                "confirmation_scope": f"探索方式: {labels} ／ Assessment: {safe_aid}",
                "confirmation_impact": preflight["operation_scope"]["description"],
                "zero_additional_tx": preflight["zero_additional_tx"],
                "preflight": preflight,
            }, status_code=403)

        mgr = _exploration_manager_for(server)
        from wscan.sasori_provider import resolve_sasori_dir
        try:
            run_info = await mgr.start_methods(
                principal=principal,
                assessment_id=safe_aid,
                scan_id=scan_id,
                methods=selected_methods,
                scope_policy=scope_policy,
                budget=budget,
                exploration_only_enabled=exp_enabled,
                sasori_crawl_enabled=_sasori_crawl_flag_enabled(server),
                sasori_dir=resolve_sasori_dir(getattr(server, "_sasori_operator_cfg", None)),
                sasori_required=_sasori_required_flag_enabled(server),
            )
        except ValueError as exc:
            if str(exc) != "manual_observation_owned_by_another_assessment":
                raise
            return JSONResponse({
                "started": False,
                "error": MANUAL_OBSERVATION_CONFLICT_MESSAGE,
                "reason_code": str(exc),
            }, status_code=409)
        store.set_active_mode(principal, safe_aid, work_view="explore",
                              assistance_mode=scope_state.get("current_assistance", "manual"),
                              profile=ExecutionProfile.EXPLORATION_ONLY.value)
        return JSONResponse({
            "started": True,
            "run_id": run_info["run_id"],
            "assessment_id": safe_aid,
            "scan_id": scan_id,
            "selected_methods": selected_methods,
            "zero_additional_tx": preflight["zero_additional_tx"],
            "preflight": preflight,
            "methods_state": run_info["methods"],
            "graph_link": preflight["graph_link"],
        })

    @app.post("/api/v1/workspace/exploration/stop")
    async def api_workspace_exploration_stop(request: Request):
        body, err_resp = await _parse_strict_json_object(request, allow_empty=True)
        if err_resp is not None:
            return err_resp
        assert body is not None

        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
            method = str(body.get("method") or "all").strip()
            principal = principal_digest(getattr(server, "auth_token", ""))
            mgr = _exploration_manager_for(server)
            res = await mgr.stop_methods(principal=principal, assessment_id=safe_aid, method=method)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({
            "ok": True,
            "assessment_id": safe_aid,
            **res,
        })
