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
    if isinstance(raw, bool):
        raise _ApiError("revision は 0 以上の整数で指定してください。", 400)
    if isinstance(raw, int) and raw >= 0:
        return raw
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    raise _ApiError("revision は 0 以上の整数で指定してください。", 400)


def _normalized_url(url: str) -> str:
    origin = rules.canonical_origin(url)
    return (origin + (urlsplit(url).path or "").rstrip("/")) if origin else url


def _llm_section(settings: dict) -> tuple[list[Any], dict[str, int]]:
    raw = settings.get("llm")
    if not isinstance(raw, dict):
        return [], {}
    return (
        list(raw["connections"]) if isinstance(raw.get("connections"), list) else [],
        dict(raw["revisions"]) if isinstance(raw.get("revisions"), dict) else {},
    )


def _raw_index(raw_conns: list[Any], conn_id: str) -> int:
    return next((i for i, item in enumerate(raw_conns) if isinstance(item, dict) and item.get("id") == conn_id), -1)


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
                items.append({
                    "id": err.get("id") or "", "source": "saved", "readonly": False,
                    "unreadable": True, "active": False, "unused": True, "error": err["reason"],
                })
        backup = server._settings_path().with_suffix(".json.corrupt")
        if backup.exists():
            notices.append({"key": "corrupt", "reason": _LOST.format(backup.name)})
        return {"connections": items, "usable": loaded.usable, "notices": notices}

    def review(conn: dict, existing: dict | None, confirm, *, copy_secret: bool = False, has_secret: bool = False):
        impacts = rules.connection_usage_impacts(conn["id"], server.llm_cfg, server.list_schedules()) if existing else []
        ext_url = _normalized_url(conn["base_url"]) if rules.is_external_base_url(conn["provider"], conn["base_url"]) else ""
        if existing is None:
            base = {"llm_connection_destination": "", "llm_connection_allow": rules.default_allow(conn["provider"]),
                    "llm_connection_allow_private": False, "tls_verify": True, "llm_connection_copy_secret": False}
            req = {"llm_connection_destination": ext_url, "llm_connection_allow": conn["allow"],
                   "llm_connection_allow_private": conn["allow_private"], "tls_verify": conn["tls_verify"],
                   "llm_connection_copy_secret": bool(copy_secret and has_secret)}
        else:
            base = {"llm_connection_destination": _normalized_url(existing["base_url"]),
                    "llm_connection_allow": existing["allow"], "llm_connection_allow_private": existing["allow_private"],
                    "tls_verify": existing["tls_verify"], "llm_connection_in_use": False}
            req = {"llm_connection_destination": ext_url, "llm_connection_allow": conn["allow"],
                   "llm_connection_allow_private": conn["allow_private"], "tls_verify": conn["tls_verify"],
                   "llm_connection_in_use": bool(existing.get("enabled", True) and not conn["enabled"] and impacts)}
        return missing_confirmations(req, base, confirm), impacts

    def _insert_mutator(cid: str, payload: dict, op_by_id: dict):
        def mutate(settings: dict) -> dict:
            raw_conns, revs = _llm_section(settings)
            cur = rules.load_saved_llm(settings.get("llm"))
            if cid in op_by_id or any(c["id"] == cid for c in cur.connections) or _raw_index(raw_conns, cid) >= 0:
                raise _ApiError("同じ ID の接続が既に存在します。", 409)
            if len(raw_conns) >= rules.MAX_CONNECTIONS:
                raise _ApiError(f"保存できる接続は最大 {rules.MAX_CONNECTIONS} 件までです。", 400)
            hw = max(int(revs.get(cid, 0) or 0), int(cur.revisions.get(cid, 0) or 0))
            created = rules.build_saved_connection(payload, high_water_revision=hw)
            raw_conns.append(created)
            revs[cid] = created["revision"]
            settings["llm"] = {"connections": raw_conns, "revisions": revs}
            return created
        return mutate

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
            op_by_id = op_map()
            loaded = rules.load_saved_llm(server._load_settings().get("llm"))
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
            created, failed = _apply(server, _insert_mutator(cid, payload, op_by_id), "保存に失敗しました。")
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
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        existing = next((c for c in loaded.connections if c["id"] == conn_id), None)
        secrets = _body_secrets(body) + (list(rules.saved_secrets_of(existing)) if existing else [])
        with output_masks.values_scope(secrets):
            check = body.get("check", False)
            if not isinstance(check, bool):
                return _err("check は true か false で指定してください。")
            if existing is None:
                return _err("環境変数または設定ファイルの接続は読み取り専用のため変更できません。", 409) if conn_id in op_by_id else _err("接続が見つかりません。", 404)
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

            def mutate(settings: dict) -> dict:
                raw_conns, revs = _llm_section(settings)
                cur = rules.load_saved_llm(settings.get("llm"))
                cur_entry = next((c for c in cur.connections if c["id"] == conn_id), None)
                idx = _raw_index(raw_conns, conn_id)
                if cur_entry is None or idx < 0:
                    raise _ApiError("接続が見つかりません。", 404)
                if req_rev != cur_entry["revision"]:
                    raise _ApiError(_STALE, 409)
                hw = max(int(revs.get(conn_id, 0) or 0), int(cur.revisions.get(conn_id, 0) or 0))
                updated = rules.build_saved_connection(payload, existing=cur_entry, high_water_revision=hw, path_id=conn_id)
                raw_conns[idx] = updated
                revs[conn_id] = max(hw, updated["revision"])
                settings["llm"] = {"connections": raw_conns, "revisions": revs}
                return updated

            updated, failed = _apply(server, mutate, "保存に失敗しました。")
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
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        existing = next((c for c in loaded.connections if c["id"] == conn_id), None)
        with output_masks.values_scope(rules.saved_secrets_of(existing) if existing else ()):
            if existing is None and _raw_index(list(loaded.raw_entries), conn_id) < 0:
                return _err("環境変数または設定ファイルの接続は読み取り専用のため削除できません。", 409) if conn_id in op_by_id else _err("接続が見つかりません。", 404)
            try:
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            expected_rev = existing["revision"] if existing else 0
            if req_rev != expected_rev:
                return _err(_STALE, 409)
            check = body.get("check") is True or request.query_params.get("check") == "true"
            confirm = _confirm_list(body.get("confirm")) + request.query_params.getlist("confirm")
            impacts = rules.connection_usage_impacts(conn_id, server.llm_cfg, server.list_schedules())
            warnings = missing_confirmations({"llm_connection_in_use": bool(impacts)}, {"llm_connection_in_use": False}, confirm)
            if check:
                return JSONResponse({"warnings": warnings, **({"impacts": impacts} if impacts else {})})

            def mutate(settings: dict) -> None:
                raw_conns, revs = _llm_section(settings)
                cur = rules.load_saved_llm(settings.get("llm"))
                cur_entry = next((c for c in cur.connections if c["id"] == conn_id), None)
                idx = _raw_index(raw_conns, conn_id)
                if idx < 0:
                    raise _ApiError("接続が見つかりません。", 404)
                exp = cur_entry["revision"] if cur_entry else 0
                if req_rev != exp:
                    raise _ApiError(_STALE, 409)
                raw_conns.pop(idx)
                revs[conn_id] = max(int(revs.get(conn_id, 0) or 0), int(cur.revisions.get(conn_id, 0) or 0), exp)
                settings["llm"] = {"connections": raw_conns, "revisions": revs}

            _, failed = _apply(server, mutate, "削除に失敗しました。")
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
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        source = next((c for c in loaded.connections if c["id"] == conn_id), None)
        with output_masks.values_scope(rules.saved_secrets_of(source) if source else ()):
            if source is None:
                return _err("環境変数または設定ファイルの接続は複製できません。", 409) if conn_id in op_by_id else _err("接続が見つかりません。", 404)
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
                "id": new_id, "name": body.get("name", source["name"]), "provider": source["provider"],
                "base_url": target_url, "model": source["model"], "enabled": source["enabled"],
                "auth": dict(source["auth"]), "headers": dict(source["headers"]) if copy_secret else {},
                "api_key": source["api_key"] if copy_secret else "", "allow": list(source["allow"]),
                "allow_private": source["allow_private"], "tls_verify": source["tls_verify"],
                "timeout": source["timeout"], "max_retries": source["max_retries"],
                "max_output": source["max_output"], "concurrency": source["concurrency"],
            }
            try:
                preview = rules.build_saved_connection(dup_payload, high_water_revision=loaded.revisions.get(new_id, 0))
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            warnings, _ = review(preview, None, _confirm_list(body.get("confirm")),
                                 copy_secret=copy_secret, has_secret=bool(source["api_key"] or source["headers"]))
            if check:
                return JSONResponse({"warnings": warnings})
            created, failed = _apply(server, _insert_mutator(new_id, dup_payload, op_by_id), "複製に失敗しました。")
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
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        existing = next((c for c in loaded.connections if c["id"] == conn_id), None)
        with output_masks.values_scope(rules.saved_secrets_of(existing) if existing else ()):
            if existing is None:
                return _err("環境変数または設定ファイルの接続は読み取り専用のため変更できません。", 409) if conn_id in op_by_id else _err("接続が見つかりません。", 404)
            try:
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != existing["revision"]:
                return _err(_STALE, 409)

            def mutate(settings: dict) -> dict:
                raw_conns, revs = _llm_section(settings)
                cur = rules.load_saved_llm(settings.get("llm"))
                cur_entry = next((c for c in cur.connections if c["id"] == conn_id), None)
                idx = _raw_index(raw_conns, conn_id)
                if cur_entry is None or idx < 0:
                    raise _ApiError("接続が見つかりません。", 404)
                if req_rev != cur_entry["revision"]:
                    raise _ApiError(_STALE, 409)
                updated = dict(cur_entry)
                had_key = bool(updated.get("api_key"))
                updated["api_key"] = ""
                updated["api_key_destination"] = rules.canonical_origin(updated["base_url"]) if updated.get("headers") else ""
                hw = max(int(revs.get(conn_id, 0) or 0), int(cur.revisions.get(conn_id, 0) or 0), cur_entry["revision"])
                if had_key or updated["api_key_destination"] != cur_entry.get("api_key_destination"):
                    updated["revision"] = hw + 1
                raw_conns[idx] = updated
                revs[conn_id] = max(hw, updated["revision"])
                settings["llm"] = {"connections": raw_conns, "revisions": revs}
                return updated

            updated, failed = _apply(server, mutate, "秘密の削除に失敗しました。")
            if failed is not None:
                return failed
            server._audit("llm_connection_secret_delete", server._client_ip(request), f"id={conn_id}")
            shadow = op_by_id[conn_id]["source"] if conn_id in op_by_id else ""
            return JSONResponse({"status": "ok", "connection": rules.public_connection_dict(updated, shadowed_by=shadow)})

    return router
