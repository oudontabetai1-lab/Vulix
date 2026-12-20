"""共通ワークスペース API（表示状態・停止確認付き切替・権限再検証・移行プレビュー）。

実行エンジンや権限境界（wscan/permission_boundary.py, wscan/llm_privacy.py）を弱めず、
既存の /app シェルから共通ヘッダーと作業ビュー移動を安全に扱うためのサーバー側契約。
"""
from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from wscan.permission_boundary import ExecutionProfile
from wscan.runtime_scope_guard import ScopePolicy
from wscan.workspace_model import (
    AssessmentWorkspaceStore,
    PASSIVE_WORK_VIEWS,
    build_workspace_descriptor,
    evaluate_view_transition,
    preview_legacy_migration,
    principal_digest,
    safe_assessment_id,
)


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


def _exploration_flag_enabled(server: Any) -> bool:
    defaults = getattr(server, "default_scan_cfg", None) or {}
    toggles = defaults.get("toggles") if isinstance(defaults, dict) else {}
    return bool(isinstance(toggles, dict) and toggles.get("exploration_only_profile", False))


def _store_for(server: Any) -> AssessmentWorkspaceStore:
    store = getattr(server, "_workspace_store", None)
    if store is None:
        store = AssessmentWorkspaceStore()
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
            "reason": "" if has_auth else "権限不足: サーバー認証トークン設定時のみサーバー永続化を利用できます（現在はローカル下書きのみ）。",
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


def _build_scope_policy_for_confirmation(server: Any, target_url: str) -> ScopePolicy | None:
    candidate = str(target_url or getattr(server, "api_target", "") or "").strip()
    if not candidate:
        return None
    if not (candidate.startswith("http://") or candidate.startswith("https://")):
        return None
    return ScopePolicy(target_urls=(candidate,))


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
        scopes = server._list_context_chat_scopes() if hasattr(server, "_list_context_chat_scopes") else []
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

        return JSONResponse({
            **descriptor,
            "principal_id": principal,
            "authenticated": bool(getattr(server, "auth_token", "")),
            "assessment_id": safe_aid,
            "assessments": assessment_ids,
            "scans_in_assessment": scoped_scans,
            "active_target": (selected_scan.get("target") if isinstance(selected_scan, dict) else "") or getattr(server, "api_target", "") or "",
            "communication": comm,
            "scope_state": scope_state,
            "backend_status": _backend_status(server, scoped_scans),
        })

    @app.post("/api/v1/workspace/stop")
    async def api_workspace_stop(request: Request):
        """共通ヘッダーの停止操作。実行中スキャンと手動巡回を停止し、残処理を確認する。"""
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
        """作業ビュー・支援方式の遷移を評価し、安全制約（停止確認・権限再検証）を強制する。"""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected"}, status_code=400)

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
        # 停止確認済みフラグは、実際に通信・待機処理がゼロになった場合だけ立てる
        actually_stopped = (
            stop_confirmed
            and not stop_error
            and comm["active_communication"] is False
            and comm["pending_jobs"] == 0
        )

        requested_profile_change = body.get("requested_profile_change")
        if requested_profile_change is not None:
            requested_profile_change = str(requested_profile_change)

        scope_policy = None
        if requested_profile_change is not None:
            scope_policy = _build_scope_policy_for_confirmation(
                server, str(body.get("scope_target_url", "") or "")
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
            current_profile=scope_state.get("current_profile", ExecutionProfile.ADVISOR.value),
            user_confirmed_permission=bool(body.get("user_confirmed_permission", False)),
            scope_policy=scope_policy,
            llm_cfg=_effective_llm_cfg(server),
            exploration_only_enabled=_exploration_flag_enabled(server),
        )

        # 遷移元ビューの状態保存（機密除去済み）
        saved_state = body.get("save_view_state")
        if isinstance(saved_state, dict) and from_view in ("observe", "explore", "inspect", "review"):
            store.save_view_state(principal, safe_aid, from_view, saved_state)

        if evaluation.transitioned:
            next_profile = (
                requested_profile_change
                if requested_profile_change is not None
                else scope_state.get("current_profile", ExecutionProfile.ADVISOR.value)
            )
            scope_state = store.set_active_mode(
                principal,
                safe_aid,
                work_view=evaluation.effective_view,
                assistance_mode=evaluation.effective_assistance,
                profile=next_profile,
            )

        http_status = 200 if evaluation.transitioned else (409 if evaluation.status == "held" else 403)
        return JSONResponse({
            **evaluation.to_dict(),
            "assessment_id": safe_aid,
            "principal_id": principal,
            "communication": comm,
            "scope_state": scope_state,
            "restored_view_state": scope_state.get("views", {}).get(evaluation.effective_view),
        }, status_code=http_status)

    @app.post("/api/v1/workspace/view-state")
    async def api_workspace_view_state(request: Request):
        """同一 Assessment 内で作業ビューの選択・絞り込み・スクロール・下書きを保存する。"""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected"}, status_code=400)
        try:
            safe_aid = safe_assessment_id(body.get("assessment_id", "default"))
            view_id = str(body.get("view_id") or "")
            state = body.get("state") if isinstance(body.get("state"), dict) else {}
            principal = principal_digest(getattr(server, "auth_token", ""))
            saved = _store_for(server).save_view_state(principal, safe_aid, view_id, state)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({
            "ok": True,
            "assessment_id": safe_aid,
            "view_id": view_id,
            "state": saved,
        })

    @app.post("/api/v1/workspace/migration-preview")
    async def api_workspace_migration_preview(request: Request):
        """旧 Normal / Agent / Hybrid 設定の非破壊移行プレビューを返す（旧データを上書きしない）。"""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected"}, status_code=400)
        raw_cfg = body.get("config", body)
        preview = preview_legacy_migration(raw_cfg)
        return JSONResponse(preview, status_code=200)
