"""LLM 接続の保存・秘密管理 API（``/api/v1/settings/llm``）。検証は ``wscan.llm_settings``。"""
from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from wscan import llm_settings as rules
from wscan import output_masks
from wscan.settings_schema import missing_confirmations

_UNAVAILABLE = "LLM 接続設定は、serve で開いたダッシュボードでだけ使えます。"
_STALE = "接続が別の操作で更新されています。最新の revision でやり直してください。"
_LOST = ("設定ファイルが壊れていたため退避しました。保存した接続も失われています。内容を確認して保存し直し、"
         "不要なら退避ファイル（{}）を消してください。")


class _ApiError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message, self.status = message, status


def _err(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _body_secrets(body: Any) -> list[str]:
    if not isinstance(body, dict):
        return []
    vals = [body["api_key"]] if isinstance(body.get("api_key"), str) and body["api_key"] else []
    if isinstance(body.get("headers"), dict):
        vals.extend(v for v in body["headers"].values() if isinstance(v, str) and v)
    return vals


def _confirm_list(raw: Any) -> list[str]:
    return [k for k in raw if isinstance(k, str)] if isinstance(raw, list) else []


def _parse_revision(raw: Any) -> int:
    if not isinstance(raw, bool) and isinstance(raw, int) and raw >= 0:
        return raw
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    raise _ApiError("revision は 0 以上の整数で指定してください。", 400)


def _norm_url(url: str) -> str:
    origin = rules.canonical_origin(url)
    return (origin + (urlsplit(url).path or "").rstrip("/")) if origin else url


def _llm_section(settings: dict) -> tuple[dict, list[Any], dict[str, int]]:
    """``settings["llm"]`` を壊さずに取り出す。未知の上位キーを保ち、保てない破損形は 409 で拒否。"""
    raw = settings.get("llm")
    if raw is None:
        return {}, [], {}
    if not isinstance(raw, dict):
        raise _ApiError("保存された llm 設定が壊れているため変更できません。不要な壊れ設定を削除してからやり直してください。", 409)
    raw_conns = raw.get("connections", [])
    if not isinstance(raw_conns, list):
        raise _ApiError("保存された llm.connections が配列ではないため変更できません。壊れた設定を削除してからやり直してください。", 409)
    raw_revs = raw.get("revisions", {})
    if not isinstance(raw_revs, dict):
        raise _ApiError("保存された llm.revisions がオブジェクトではないため変更できません。壊れた設定を削除してからやり直してください。", 409)
    return dict(raw), list(raw_conns), dict(raw_revs)


def _raw_index(raw_conns: list[Any], conn_id: str) -> int:
    return next((i for i, x in enumerate(raw_conns) if isinstance(x, dict) and x.get("id") == conn_id), -1)


def _target_index(cur: rules.LoadedSavedLLM, raw_conns: list[Any], conn_id: str, *, allow_unreadable: bool = False) -> int:
    """読める行があればその正確な index、無くて allow_unreadable のときだけ読めない行の index。"""
    if conn_id in cur.valid_indices:
        return cur.valid_indices[conn_id]
    return _raw_index(raw_conns, conn_id) if allow_unreadable else -1


async def _json_obj(request: Request, *, optional: bool = False) -> dict:
    if optional and not (await request.body()).strip():
        return {}
    try:
        body = await request.json()
    except Exception as exc:
        raise _ApiError("Invalid JSON", 400) from exc
    if not isinstance(body, dict):
        raise _ApiError("JSON オブジェクトを指定してください。", 400)
    return body


def _apply(server, mutate, fail_msg: str):
    try:
        return server._update_settings(mutate), None
    except _ApiError as exc:
        return None, _err(exc.message, exc.status)
    except rules.ValidationError as exc:
        return None, _err(str(exc), 400)
    except Exception:
        return None, _err(fail_msg, 500)


def llm_settings_router(server) -> APIRouter:
    router = APIRouter(prefix="/api/v1/settings/llm")

    def not_serve() -> JSONResponse | None:
        return _err(_UNAVAILABLE, 409) if server.server_configured is None else None

    def op_map() -> dict[str, dict]:
        return {c["id"]: c for c in rules.operator_connections(server.llm_cfg, os.environ)}

    def describe() -> dict:
        op_list = rules.operator_connections(server.llm_cfg, os.environ)
        op_by_id = {c["id"]: c for c in op_list}
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        items, notices = list(op_list), []
        for conn in loaded.connections:
            shadow = op_by_id[conn["id"]]["source"] if conn["id"] in op_by_id else ""
            entry = rules.public_connection_dict(conn, source="saved", readonly=False, shadowed_by=shadow)
            items.append(entry)
            if shadow:
                notices.append({"key": conn["id"], "reason": entry["unused_reason"]})
        for err in loaded.errors:
            notices.append({"key": err.get("id") or "llm", "reason": err["reason"]})
            if "index" in err:
                items.append({"id": err.get("id") or "", "source": "saved", "readonly": False,
                              "unreadable": True, "active": False, "unused": True, "error": err["reason"]})
        backup = server._settings_path().with_suffix(".json.corrupt")
        if backup.exists():
            notices.append({"key": "corrupt", "reason": _LOST.format(backup.name)})
        return {"connections": items, "usable": loaded.usable, "notices": notices}

    def review(conn: dict, existing: dict | None, confirm, *, copy_secret: bool = False, has_secret: bool = False):
        impacts = rules.connection_usage_impacts(conn["id"], server.llm_cfg, server.list_schedules()) if existing else []
        ext = _norm_url(conn["base_url"]) if rules.is_external_base_url(conn["provider"], conn["base_url"]) else ""
        if existing is None:
            base = {"llm_connection_destination": "", "llm_connection_allow": rules.default_allow(conn["provider"]),
                    "llm_connection_allow_private": False, "tls_verify": True, "llm_connection_copy_secret": False}
            req = {"llm_connection_destination": ext, "llm_connection_allow": conn["allow"],
                   "llm_connection_allow_private": conn["allow_private"], "tls_verify": conn["tls_verify"],
                   "llm_connection_copy_secret": bool(copy_secret and has_secret)}
        else:
            base = {"llm_connection_destination": _norm_url(existing["base_url"]),
                    "llm_connection_allow": existing["allow"], "llm_connection_allow_private": existing["allow_private"],
                    "tls_verify": existing["tls_verify"], "llm_connection_in_use": False}
            req = {"llm_connection_destination": ext, "llm_connection_allow": conn["allow"],
                   "llm_connection_allow_private": conn["allow_private"], "tls_verify": conn["tls_verify"],
                   "llm_connection_in_use": bool(existing.get("enabled", True) and not conn["enabled"] and impacts)}
        return missing_confirmations(req, base, confirm), impacts

    def _insert(cid: str, payload: dict, op_by_id: dict):
        def mutate(settings: dict) -> dict:
            llm_obj, raw_conns, revs = _llm_section(settings)
            cur = rules.load_saved_llm(settings.get("llm"))
            if cid in op_by_id or any(c["id"] == cid for c in cur.connections) or _raw_index(raw_conns, cid) >= 0:
                raise _ApiError("同じ ID の接続が既に存在します。", 409)
            if len(raw_conns) >= rules.MAX_CONNECTIONS:
                raise _ApiError(f"保存できる接続は最大 {rules.MAX_CONNECTIONS} 件までです。", 400)
            hw = max(int(revs.get(cid, 0) or 0), int(cur.revisions.get(cid, 0) or 0))
            created = rules.build_saved_connection(payload, high_water_revision=hw)
            raw_conns.append(created)
            revs[cid] = created["revision"]
            llm_obj["connections"], llm_obj["revisions"] = raw_conns, revs
            settings["llm"] = llm_obj
            return created
        return mutate

    def _mutate_existing(conn_id: str, req_rev: int, transform, *, allow_unreadable: bool = False):
        def mutate(settings: dict):
            llm_obj, raw_conns, revs = _llm_section(settings)
            cur = rules.load_saved_llm(settings.get("llm"))
            entry = next((c for c in cur.connections if c["id"] == conn_id), None)
            idx = _target_index(cur, raw_conns, conn_id, allow_unreadable=allow_unreadable)
            if idx < 0 or (entry is None and not allow_unreadable):
                raise _ApiError("接続が見つかりません。", 404)
            exp = entry["revision"] if entry else 0
            if req_rev != exp:
                raise _ApiError(_STALE, 409)
            hw = max(int(revs.get(conn_id, 0) or 0), int(cur.revisions.get(conn_id, 0) or 0), exp)
            result = transform(raw_conns, idx, entry, hw, revs)
            llm_obj["connections"], llm_obj["revisions"] = raw_conns, revs
            settings["llm"] = llm_obj
            return result
        return mutate

    def _pre_check_existing(conn_id: str, op_by_id: dict, *, allow_unreadable: bool = False):
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        existing = next((c for c in loaded.connections if c["id"] == conn_id), None)
        has_raw = _raw_index(list(loaded.raw_entries), conn_id) >= 0
        if existing is None and not (allow_unreadable and has_raw):
            err = (_err("環境変数または設定ファイルの接続は読み取り専用のため変更できません。", 409)
                   if conn_id in op_by_id else _err("接続が見つかりません。", 404))
            return loaded, None, err
        return loaded, existing, None

    @router.get("")
    async def get_llm_settings():
        return not_serve() or JSONResponse(describe())

    @router.post("/connections")
    async def create_connection(request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        with output_masks.values_scope(_body_secrets(body)):
            check = body.get("check", False)
            if not isinstance(check, bool):
                return _err("check は true か false で指定してください。")
            payload = {k: v for k, v in body.items() if k not in ("check", "confirm")}
            op_by_id, loaded = op_map(), rules.load_saved_llm(server._load_settings().get("llm"))
            try:
                cid = rules.validate_connection_id(payload.get("id"))
                if cid in op_by_id:
                    return _err("同じ ID の接続が環境変数または設定ファイルに存在するため保存できません。", 409)
                if any(c["id"] == cid for c in loaded.connections) or _raw_index(list(loaded.raw_entries), cid) >= 0:
                    return _err("同じ ID の接続が既に存在します。", 409)
                if len(loaded.raw_entries) >= rules.MAX_CONNECTIONS:
                    return _err(f"保存できる接続は最大 {rules.MAX_CONNECTIONS} 件までです。", 400)
                preview = rules.build_saved_connection(payload, high_water_revision=loaded.revisions.get(cid, 0))
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            warnings, _ = review(preview, None, _confirm_list(body.get("confirm")))
            if check:
                return JSONResponse({"warnings": warnings})
            created, failed = _apply(server, _insert(cid, payload, op_by_id), "保存に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_create", server._client_ip(request), f"id={created['id']}")
            return JSONResponse({"status": "ok", "connection": rules.public_connection_dict(created),
                                 **({"warnings": warnings} if warnings else {})})

    @router.put("/connections/{conn_id}")
    async def update_connection(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        op_by_id = op_map()
        loaded, existing, missing = _pre_check_existing(conn_id, op_by_id)
        secrets = _body_secrets(body) + (list(rules.saved_secrets_of(existing)) if existing else [])
        with output_masks.values_scope(secrets):
            if missing is not None:
                return missing
            check = body.get("check", False)
            if not isinstance(check, bool):
                return _err("check は true か false で指定してください。")
            try:
                req_rev = _parse_revision(body.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != existing["revision"]:
                return _err(_STALE, 409)
            payload = {k: v for k, v in body.items() if k not in ("check", "confirm")}
            try:
                preview = rules.build_saved_connection(payload, existing=existing, high_water_revision=loaded.revisions.get(conn_id, 0), path_id=conn_id)
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            warnings, impacts = review(preview, existing, _confirm_list(body.get("confirm")))
            if check:
                return JSONResponse({"warnings": warnings, **({"impacts": impacts} if impacts else {})})

            def transform(raw_conns, idx, entry, hw, revs):
                upd = rules.build_saved_connection(payload, existing=entry, high_water_revision=hw, path_id=conn_id)
                raw_conns[idx], revs[conn_id] = upd, max(hw, upd["revision"])
                return upd

            updated, failed = _apply(server, _mutate_existing(conn_id, req_rev, transform), "保存に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_update", server._client_ip(request), f"id={conn_id}")
            shadow = op_by_id[conn_id]["source"] if conn_id in op_by_id else ""
            return JSONResponse({"status": "ok", "connection": rules.public_connection_dict(updated, shadowed_by=shadow),
                                 **({"warnings": warnings} if warnings else {})})

    @router.delete("/connections/{conn_id}")
    async def delete_connection(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request, optional=True)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        op_by_id = op_map()
        _loaded, existing, missing = _pre_check_existing(conn_id, op_by_id, allow_unreadable=True)
        with output_masks.values_scope(rules.saved_secrets_of(existing) if existing else ()):
            if missing is not None:
                return missing
            try:
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != (existing["revision"] if existing else 0):
                return _err(_STALE, 409)
            check = body.get("check") is True or request.query_params.get("check") == "true"
            confirm = _confirm_list(body.get("confirm")) + request.query_params.getlist("confirm")
            impacts = rules.connection_usage_impacts(conn_id, server.llm_cfg, server.list_schedules())
            warnings = missing_confirmations({"llm_connection_in_use": bool(impacts)}, {"llm_connection_in_use": False}, confirm)
            if check:
                return JSONResponse({"warnings": warnings, **({"impacts": impacts} if impacts else {})})

            def transform(raw_conns, idx, _entry, hw, revs):
                raw_conns.pop(idx)
                revs[conn_id] = hw

            _, failed = _apply(server, _mutate_existing(conn_id, req_rev, transform, allow_unreadable=True), "削除に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_delete", server._client_ip(request), f"id={conn_id}")
            return JSONResponse({"status": "ok", **({"warnings": warnings} if warnings else {})})

    @router.post("/connections/{conn_id}/duplicate")
    async def duplicate_connection(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        op_by_id = op_map()
        loaded, source, missing = _pre_check_existing(conn_id, op_by_id)
        with output_masks.values_scope(rules.saved_secrets_of(source) if source else ()):
            if missing is not None:
                return missing
            try:
                rules._reject_env_and_unknown_keys(body, rules.DUPLICATE_INPUT_KEYS)
                new_id = rules.validate_connection_id(body.get("id"))
                copy_secret, check = body.get("copy_secret", False), body.get("check", False)
                if not isinstance(copy_secret, bool) or not isinstance(check, bool):
                    raise rules.ValidationError("copy_secret と check は true か false で指定してください。")
                target_url = rules.validate_base_url(body["base_url"], source["provider"]) if "base_url" in body else source["base_url"]
                if copy_secret and (not rules.same_origin(source["base_url"], target_url) or (
                    source["api_key_destination"] and not rules.same_origin(source["api_key_destination"], target_url)
                )):
                    raise rules.ValidationError("送り先の origin が異なるため、秘密は複製できません。")
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            if new_id in op_by_id or any(c["id"] == new_id for c in loaded.connections) or _raw_index(list(loaded.raw_entries), new_id) >= 0:
                return _err("同じ ID の接続が既に存在します。", 409)
            if len(loaded.raw_entries) >= rules.MAX_CONNECTIONS:
                return _err(f"保存できる接続は最大 {rules.MAX_CONNECTIONS} 件までです。", 400)
            dup_payload = {
                **{k: source[k] for k in ("provider", "model", "enabled", "allow_private", "tls_verify", "timeout", "max_retries", "max_output", "concurrency")},
                "id": new_id, "name": body.get("name", source["name"]), "base_url": target_url,
                "auth": dict(source["auth"]), "allow": list(source["allow"]),
                "headers": dict(source["headers"]) if copy_secret else {},
                "api_key": source["api_key"] if copy_secret else "",
            }
            try:
                preview = rules.build_saved_connection(dup_payload, high_water_revision=loaded.revisions.get(new_id, 0))
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            warnings, _ = review(preview, None, _confirm_list(body.get("confirm")),
                                 copy_secret=copy_secret, has_secret=bool(source["api_key"] or source["headers"]))
            if check:
                return JSONResponse({"warnings": warnings})
            created, failed = _apply(server, _insert(new_id, dup_payload, op_by_id), "複製に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_duplicate", server._client_ip(request), f"id={new_id}")
            return JSONResponse({"status": "ok", "connection": rules.public_connection_dict(created),
                                 **({"warnings": warnings} if warnings else {})})

    @router.delete("/connections/{conn_id}/secret")
    async def delete_connection_secret(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request, optional=True)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        op_by_id = op_map()
        _loaded, existing, missing = _pre_check_existing(conn_id, op_by_id)
        with output_masks.values_scope(rules.saved_secrets_of(existing) if existing else ()):
            if missing is not None:
                return missing
            try:
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != existing["revision"]:
                return _err(_STALE, 409)

            def transform(raw_conns, idx, entry, hw, revs):
                # 残るヘッダがある場合は保存済み api_key_destination を維持し、base_url へ付け替えない。
                kept_dest = entry.get("api_key_destination", "") if entry.get("headers") else ""
                upd = {**entry, "api_key": "", "api_key_destination": kept_dest}
                if entry.get("api_key") or upd["api_key_destination"] != entry.get("api_key_destination"):
                    upd["revision"] = hw + 1
                raw_conns[idx], revs[conn_id] = upd, max(hw, upd["revision"])
                return upd

            updated, failed = _apply(server, _mutate_existing(conn_id, req_rev, transform), "秘密の削除に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_secret_delete", server._client_ip(request), f"id={conn_id}")
            shadow = op_by_id[conn_id]["source"] if conn_id in op_by_id else ""
            return JSONResponse({"status": "ok", "connection": rules.public_connection_dict(updated, shadowed_by=shadow)})

    @router.delete("/unreadable")
    async def cleanup_unreadable(request: Request):
        """読めない llm 設定（id 欠落・重複・破損トップレベル）だけを片付け、有効接続と他設定を残す。"""
        if refused := not_serve():
            return refused

        def mutate(settings: dict) -> int:
            raw = settings.get("llm")
            if raw is None:
                return 0
            if not isinstance(raw, dict):
                settings.pop("llm", None)
                return 1
            cur = rules.load_saved_llm(raw)
            kept_indices = set(cur.valid_indices.values())
            raw_conns = raw.get("connections") if isinstance(raw.get("connections"), list) else []
            removed = len(raw_conns) - len(kept_indices) + (0 if isinstance(raw.get("connections", []), list) else 1)
            removed += sum(1 for k in raw if k not in rules.STORED_TOP_KEYS)
            kept_conns = [raw_conns[i] for i in sorted(kept_indices)]
            clean_revs = dict(cur.revisions)
            if isinstance(raw.get("revisions"), dict):
                removed += sum(1 for k in raw["revisions"] if k not in clean_revs)
            elif "revisions" in raw:
                removed += 1
            settings["llm"] = {"connections": kept_conns, "revisions": clean_revs}
            return removed

        removed, failed = _apply(server, mutate, "破損設定の整理に失敗しました。")
        if failed is not None:
            return failed
        server._audit("llm_connection_delete", server._client_ip(request), "id=_unreadable")
        return JSONResponse({"status": "ok", "removed": removed, "usable": True})

    return router
