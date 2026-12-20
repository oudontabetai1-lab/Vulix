"""共通ワークスペース API（表示状態・停止確認付き切替・権限再検証・移行プレビューとロールバック）。

実行エンジンや権限境界（wscan/permission_boundary.py, wscan/llm_privacy.py）を弱めず、
既存の /app シェルから共通ヘッダーと作業ビュー移動を安全に扱うためのサーバー側契約。
"""
from __future__ import annotations

import hashlib
import asyncio
import json
import math
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from wscan.permission_boundary import ExecutionProfile, parse_execution_profile
from wscan.runtime_scope_guard import ScopePolicy
from wscan.settings_schema import preview_workspace_migration
from wscan.workspace_model import (
    AssessmentWorkspaceStore,
    PASSIVE_WORK_VIEWS,
    _assert_finite_json_value,
    build_workspace_descriptor,
    combine_permissions_non_additive,
    evaluate_view_transition,
    is_privilege_downgrade,
    load_workspace_config,
    principal_digest,
    redact_workspace_state,
    safe_assessment_id,
)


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

    active_comm = scan_in_progress or manual_running
    pending_jobs = (1 if scan_queued else 0) + (1 if aborting else 0)
    if scan_in_progress:
        running_job = {
            "kind": "scan",
            "id": str(getattr(server, "current_scan_id", "") or getattr(server, "api_scan_id", "") or ""),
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


def _store_for(server: Any) -> AssessmentWorkspaceStore:
    store = getattr(server, "_workspace_store", None)
    if store is None:
        store = AssessmentWorkspaceStore(defaults=_workspace_defaults(server))
        server._workspace_store = store
    return store


def _backend_status(server: Any, scopes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """未実装・権限不足・データなしの理由を明示する（UI が先に進めるようにする）。"""
    has_auth = bool(getattr(server, "auth_token", ""))
    has_scans = len(scopes) > 0
    return {
        "assessment_memory": {
            "available": has_auth,
            "status": "available" if has_auth else "insufficient_permission",
            "reason": "" if has_auth else "権限不足: サーバー認証トークン設定時のみサーバー永続化を利用できます（現在は Assessment 共有メモリ下書きのみ）。",
        },
        "exploration_launcher": {
            "available": False,
            "status": "not_implemented",
            "reason": "未実装: 共通ワークスペースからの直接探索ジョブ起動は後続対応です。既存の Crawl / Knowledge / Task ビューを参照できます。",
        },
        "copilot_content": {
            "available": True,
            "status": "readonly_frame",
            "reason": "読取専用コパイロット枠（コンテキストチャット連携・任意・対象通信なし）。",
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
                return dict(inner) if isinstance(inner, dict) else dict(raw)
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


def _resolve_server_scope_policy(server: Any, assessment_id: str) -> tuple[ScopePolicy | None, str]:
    """サーバー側の設定・保存済み Assessment スキャンだけから ScopePolicy を構築する。

    リクエスト本文の自己申告 URL は一切信用しない。サーバーレベルのホスト許可/拒否ルール
    （_scope_error）も通過させる。
    """
    target_urls: list[str] = []
    access_urls: list[str] = []
    exclude_urls: list[str] = []

    scopes = server._list_context_chat_scopes() if hasattr(server, "_list_context_chat_scopes") else []
    for item in scopes:
        if not isinstance(item, dict):
            continue
        if str(item.get("assessment_id") or "default") != assessment_id:
            continue
        sid = str(item.get("scan_id") or "").strip()
        stored = _read_scan_stored_config(server, sid) or {}
        for u in _extract_urls(stored.get("url")) + _extract_urls(item.get("target")):
            target_urls.append(u)
        target_urls.extend(_extract_urls(stored.get("target_urls")))
        access_urls.extend(_extract_urls(stored.get("access_urls")))
        exclude_urls.extend(_extract_urls(stored.get("exclude_urls")))

    # サーバーのアクティブ設定・既定設定に含まれるスコープ（現在の Assessment に属する場合または既定設定）
    defaults = getattr(server, "default_scan_cfg", None) or {}
    if isinstance(defaults, dict):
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
    for u in dict.fromkeys(target_urls):
        if callable(scope_checker) and scope_checker(u):
            continue
        clean_targets.append(u)
    clean_access: list[str] = []
    for u in dict.fromkeys(access_urls):
        if callable(scope_checker) and scope_checker(u):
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

        stopper = getattr(server, "_workspace_stop_hook", None)
        if callable(stopper):
            try:
                res = stopper()
                if hasattr(res, "__await__"):
                    res = await res
                if isinstance(res, dict) and not res.get("ok", True):
                    stop_error = str(res.get("error") or "停止処理が拒否されました。")
                else:
                    stop_requested = True
            except Exception as exc:
                stop_error = str(exc)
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
                        await manual_sess.stop()
                        stop_requested = True
            except Exception as exc:
                stop_error = str(exc)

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
            stopper = getattr(server, "_workspace_stop_hook", None)
            if callable(stopper):
                try:
                    res = stopper()
                    if hasattr(res, "__await__"):
                        res = await res
                    if isinstance(res, dict) and not res.get("ok", True):
                        stop_error = str(res.get("error") or "停止に失敗しました。")
                    else:
                        stop_confirmed = True
                except Exception as exc:
                    stop_error = str(exc)
            else:
                try:
                    if hasattr(server, "abort_is_accepted") and server.abort_is_accepted():
                        server.request_abort()
                        server.api_scan_status = "aborting"
                    manual_sess = getattr(server, "manual_crawl_session", None)
                    if manual_sess is not None:
                        st = manual_sess.status()
                        if isinstance(st, dict) and st.get("running"):
                            await manual_sess.stop()
                    stop_confirmed = True
                except Exception as exc:
                    stop_error = str(exc)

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
