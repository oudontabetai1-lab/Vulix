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
_OP_CONFLICT = "同じ ID の接続が環境変数または設定ファイルに存在するため保存できません（別の id なら保存できます）。"
_HDR_REMAIN_NOTICE = "追加ヘッダの値は残ります。削除するには更新（PUT）で headers に空オブジェクト（{}）を指定してください。"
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
    return list(rules.maskable_secret_values(
        body["api_key"] if isinstance(body.get("api_key"), str) else "",
        body.get("headers") if isinstance(body.get("headers"), dict) else None,
    ))


def _confirm_list(raw: Any) -> list[str]:
    return [k for k in raw if isinstance(k, str)] if isinstance(raw, list) else []


def _parse_revision(raw: Any) -> int:
    if not isinstance(raw, bool) and isinstance(raw, int) and 0 <= raw <= 2**63 - 1:
        return raw
    if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 18:
        try:
            return int(raw)
        except ValueError:
            pass
    raise _ApiError("revision は 0 以上の整数で指定してください。", 400)


def _safe_rev_int(value: Any) -> int:
    if not isinstance(value, bool) and isinstance(value, int) and value >= 0:
        return value
    return 0


def _parse_check(body: dict, query_params) -> bool:
    """全変更系 API 共通の check 解析（query / body とも厳格な真偽値のみ許可）。"""
    q_list = query_params.getlist("check")
    if len(q_list) > 1:
        raise _ApiError("check は 1 つだけ指定してください。", 400)
    has_q = len(q_list) == 1
    has_b = "check" in body
    q_val = b_val = False
    if has_q:
        raw_q = q_list[0]
        if raw_q == "true":
            q_val = True
        elif raw_q == "false":
            q_val = False
        else:
            raise _ApiError("check は true か false で指定してください。", 400)
    if has_b:
        if not isinstance(body["check"], bool):
            raise _ApiError("check は true か false で指定してください。", 400)
        b_val = body["check"]
    if has_q and has_b and q_val != b_val:
        raise _ApiError("クエリと本文の check が一致しません。", 400)
    return b_val if has_b else (q_val if has_q else False)


def _plan_unreadable_cleanup(raw: Any) -> tuple[list[dict], dict | None]:
    """id が無い・不正・重複の行と構造破損だけを片付け対象にする。

    有効な id を持つ未知項目付き行や未知の上位キーは残す（``usable=False`` を保つ）。
    id が不正な行は入力値を返さず index と理由だけにする。
    """
    if raw is None:
        return [], None
    targets: list[dict] = []
    if not isinstance(raw, dict):
        targets.append({"target": "llm", "reason": "llm 設定がオブジェクトではありません。", "api_key_set": None})
        return targets, None
    next_llm = dict(raw)
    cur = rules.load_saved_llm(raw)

    # 1. revisions の破損・非整数エントリ
    if "revisions" in raw and not isinstance(raw["revisions"], dict):
        targets.append({"target": "revisions", "reason": "llm.revisions がオブジェクトではありません。", "api_key_set": False})
        next_llm["revisions"] = dict(cur.revisions)
    elif isinstance(raw.get("revisions"), dict):
        clean_revs = {}
        bad_rev = False
        for k, v in raw["revisions"].items():
            if isinstance(k, str) and rules.ID_RE.fullmatch(k) and not isinstance(v, bool) and isinstance(v, int) and v >= 0:
                clean_revs[k] = v
            else:
                bad_rev = True
        if bad_rev:
            targets.append({"target": "revisions", "reason": "llm.revisions に不正な値があります。", "api_key_set": False})
            next_llm["revisions"] = clean_revs

    # 2. connections の構造破損・id 欠落/不正・重複行のみ除去（正当 id の未知項目行は保持）
    if "connections" in raw and not isinstance(raw["connections"], list):
        targets.append({"target": "connections", "reason": "llm.connections が配列ではありません。", "api_key_set": None})
        next_llm["connections"] = []
    elif isinstance(raw.get("connections"), list):
        kept: list[Any] = []
        seen_ids: set[str] = set()
        for idx, item in enumerate(raw["connections"]):
            has_key = isinstance(item, dict) and bool(item.get("api_key"))
            if not isinstance(item, dict):
                targets.append({"index": idx, "reason": "接続エントリがオブジェクトではありません。", "api_key_set": None})
                continue
            raw_id = item.get("id")
            if not isinstance(raw_id, str) or not rules.ID_RE.fullmatch(raw_id):
                # 不正な id には入力値（秘密を含む恐れ）がそのまま入り得るため id を出さない。
                targets.append({"index": idx, "reason": "id が欠落または不正です。", "api_key_set": has_key})
                continue
            if raw_id in cur.valid_indices:
                if cur.valid_indices[raw_id] == idx:
                    kept.append(item)
                    seen_ids.add(raw_id)
                else:
                    targets.append({"index": idx, "id": raw_id, "reason": "同じ id の保存接続が重複しています。", "api_key_set": has_key})
            elif raw_id in seen_ids:
                targets.append({"index": idx, "id": raw_id, "reason": "同じ id の保存接続が重複しています。", "api_key_set": has_key})
            else:
                kept.append(item)
                seen_ids.add(raw_id)
        next_llm["connections"] = kept
    return targets, next_llm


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

    def yaml_cfg() -> dict:
        return server.llm_yaml_cfg if server.llm_yaml_cfg is not None else server.llm_cfg

    def op_map() -> dict[str, dict]:
        return {c["id"]: c for c in rules.operator_connections(yaml_cfg(), os.environ)}

    def describe() -> dict:
        op_list = rules.operator_connections(yaml_cfg(), os.environ)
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
            safe_id = err.get("id") if isinstance(err.get("id"), str) and rules.ID_RE.fullmatch(err["id"]) else ""
            if "index" in err:
                notices.append({"key": safe_id, "index": err["index"], "reason": err["reason"]})
                items.append({"id": safe_id, "index": err["index"], "source": "saved", "readonly": False,
                              "unreadable": True, "active": False, "unused": True, "error": err["reason"]})
            else:
                notices.append({"key": safe_id or "llm", "reason": err["reason"]})
        backup = server._settings_path().with_suffix(".json.corrupt")
        if backup.exists():
            notices.append({"key": "corrupt", "reason": _LOST.format(backup.name)})
        return {"connections": items, "usable": loaded.usable, "notices": notices}

    def review(conn: dict, existing: dict | None, confirm, *, copy_secret: bool = False, has_secret: bool = False):
        impacts = rules.connection_usage_impacts(conn["id"], yaml_cfg(), server.list_schedules()) if existing else []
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
            hw = max(_safe_rev_int(revs.get(cid, 0)), _safe_rev_int(cur.revisions.get(cid, 0)))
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
            hw = max(_safe_rev_int(revs.get(conn_id, 0)), _safe_rev_int(cur.revisions.get(conn_id, 0)), exp)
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
            try:
                check = _parse_check(body, request.query_params)
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            payload = {k: v for k, v in body.items() if k not in ("check", "confirm")}
            op_by_id, loaded = op_map(), rules.load_saved_llm(server._load_settings().get("llm"))
            try:
                cid = rules.validate_connection_id(payload.get("id"))
                if cid in op_by_id:
                    return _err(_OP_CONFLICT, 409)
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
            try:
                check = _parse_check(body, request.query_params)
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
                check = _parse_check(body, request.query_params)
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != (existing["revision"] if existing else 0):
                return _err(_STALE, 409)
            confirm = _confirm_list(body.get("confirm")) + request.query_params.getlist("confirm")
            impacts = rules.connection_usage_impacts(conn_id, yaml_cfg(), server.list_schedules())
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
                check = _parse_check(body, request.query_params)
                rules._reject_env_and_unknown_keys(body, rules.DUPLICATE_INPUT_KEYS)
                new_id = rules.validate_connection_id(body.get("id"))
                copy_secret = body.get("copy_secret", False)
                if not isinstance(copy_secret, bool):
                    raise rules.ValidationError("copy_secret は true か false で指定してください。")
                target_url = rules.validate_base_url(body["base_url"], source["provider"]) if "base_url" in body else source["base_url"]
                if copy_secret and (not rules.same_origin(source["base_url"], target_url) or (
                    source["api_key_destination"] and not rules.same_origin(source["api_key_destination"], target_url)
                )):
                    raise rules.ValidationError("送り先の origin が異なるため、秘密は複製できません。")
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            except rules.ValidationError as exc:
                return _err(str(exc), 400)
            if new_id in op_by_id:
                return _err(_OP_CONFLICT, 409)
            if any(c["id"] == new_id for c in loaded.connections) or _raw_index(list(loaded.raw_entries), new_id) >= 0:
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
                check = _parse_check(body, request.query_params)
                req_rev = _parse_revision(body.get("revision") if body.get("revision") is not None else request.query_params.get("revision"))
            except _ApiError as exc:
                return _err(exc.message, exc.status)
            if req_rev != existing["revision"]:
                return _err(_STALE, 409)
            rem_headers = sorted(existing.get("headers") or ())
            notices = [{"key": "headers", "reason": _HDR_REMAIN_NOTICE}] if rem_headers else []
            if check:
                return JSONResponse({
                    "warnings": [], "will_clear_api_key": bool(existing.get("api_key")),
                    "remaining_headers": rem_headers, **({"notices": notices} if notices else {}),
                })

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
            rem_after = sorted(updated.get("headers") or ())
            after_notices = [{"key": "headers", "reason": _HDR_REMAIN_NOTICE}] if rem_after else []
            return JSONResponse({
                "status": "ok", "connection": rules.public_connection_dict(updated, shadowed_by=shadow),
                **({"notices": after_notices} if after_notices else {}),
            })

    @router.delete("/unreadable")
    async def cleanup_unreadable(request: Request):
        """id 欠落・不正・重複行、構造破損、退避済み .corrupt を片付け、正当 id の行・未知上位キー・他設定を残す。"""
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request, optional=True)
            check = _parse_check(body, request.query_params)
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        confirm = _confirm_list(body.get("confirm")) + request.query_params.getlist("confirm")
        corrupt_path = server._settings_path().with_suffix(".json.corrupt")
        raw_pre = server._load_settings().get("llm")
        targets_pre, _ = _plan_unreadable_cleanup(raw_pre)
        if corrupt_path.exists():
            targets_pre.append({
                "target": "corrupt_backup",
                "reason": "退避された壊れた設定ファイル（wscan_settings.json.corrupt）を削除します。",
                "api_key_set": None,
            })
        warnings = missing_confirmations({"llm_unreadable_cleanup": bool(targets_pre)}, {"llm_unreadable_cleanup": False}, confirm)
        if check:
            return JSONResponse({"targets": targets_pre, "warnings": warnings})

        def mutate(settings: dict) -> tuple[int, bool]:
            targets, next_llm = _plan_unreadable_cleanup(settings.get("llm"))
            if next_llm is None:
                settings.pop("llm", None)
            else:
                settings["llm"] = next_llm
            removed_corrupt = 0
            if corrupt_path.exists():
                corrupt_path.unlink(missing_ok=True)
                removed_corrupt = 1
            usable_after = rules.load_saved_llm(settings.get("llm")).usable
            return len(targets) + removed_corrupt, usable_after

        result, failed = _apply(server, mutate, "破損設定の整理に失敗しました。")
        if failed is not None:
            return failed
        removed, usable_after = result
        server._audit("llm_connection_delete", server._client_ip(request), "id=_unreadable")
        return JSONResponse({"status": "ok", "removed": removed, "usable": usable_after,
                             **({"warnings": warnings} if warnings else {})})

    return router
