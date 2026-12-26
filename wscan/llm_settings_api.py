"""LLM 接続の保存・秘密管理 API（``/api/v1/settings/llm``）。検証は ``wscan.llm_settings``。"""
from __future__ import annotations

import base64
import contextlib
import json
import os
import time
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from wscan import llm_budget, llm_cache, llm_client, llm_endpoint, llm_gate, llm_privacy, llm_profiles, output_masks
from wscan import llm_settings as rules
from wscan.settings_schema import missing_confirmations

_INFER_PROMPT = "Reply with OK."
_INFER_MAX_OUTPUT = 8
_INFER_INPUT_KEYS = frozenset({"model", "capabilities"})
_LIMITS_INPUT_KEYS = frozenset({"budget", "revision", "check", "confirm"})
_INFER_PROBES = frozenset({"streaming", "reasoning_effort", "vision"})
_CAPS_INPUT_KEYS = frozenset({"revision", "models", "model", "capabilities"})
_MAX_CAPS_MODELS = 500
_CAP_ENTRY_KEYS = frozenset({"state", "value"})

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


def _expand_secret_variants(values: list[str]) -> list[str]:
    """秘密値の生文字列に加え、URL エンコード・JSON エスケープ表現も伏せ込み対象にする。"""
    out: list[str] = []
    seen: set[str] = set()

    def _add(v: str) -> None:
        if v and v not in seen:
            seen.add(v)
            out.append(v)

    for raw in values:
        if not isinstance(raw, str) or not raw:
            continue
        _add(raw)
        enc = quote(raw, safe="")
        if enc != raw:
            _add(enc)
            _add(enc.lower())
        j_esc = json.dumps(raw, ensure_ascii=True)[1:-1]
        if j_esc != raw:
            _add(j_esc)
        j_uni = json.dumps(raw, ensure_ascii=False)[1:-1]
        if j_uni != raw:
            _add(j_uni)
    return out


def _url_secret_values(*urls: str) -> list[str]:
    """URL の userinfo と Basic 認証値（生・unquote・base64）を抽出する。"""
    found: list[str] = []
    for raw in urls:
        if not isinstance(raw, str) or "@" not in raw:
            continue
        try:
            sp = urlsplit(raw)
        except ValueError:
            continue
        u, p = sp.username or "", sp.password or ""
        if not (u or p):
            continue
        for pair in ((u, p), (unquote(u), unquote(p))):
            pu, pp = pair
            if pu:
                found.append(pu)
            if pp:
                found.append(pp)
            cred = f"{pu}:{pp}"
            found.append(cred)
            b64 = base64.b64encode(cred.encode("utf-8")).decode("ascii")
            found.append(b64)
            found.append(f"Basic {b64}")
    return found


def _conn_non_saved_secrets(conn: llm_profiles.LLMConnection, *extra_urls: str) -> list[str]:
    """非保存接続（env/YAML）の解決キーと URL userinfo / Basic 値を伏せ込み用に集める。"""
    vals: list[str] = []
    if not conn.saved:
        key = llm_profiles.resolve_connection_api_key(conn)
        if key and key != llm_endpoint.NO_API_KEY:
            vals.append(key)
    vals.extend(_url_secret_values(conn.base_url, *extra_urls))
    return _expand_secret_variants(vals)


@contextlib.contextmanager
def _secret_mask_scope(conn: llm_profiles.LLMConnection, store, *extra_urls: str):
    """保存接続（store）と非保存接続（キー・userinfo・Basic・エンコード変種）をまとめて伏せる。"""
    with contextlib.ExitStack() as stack:
        if store is not None:
            stack.enter_context(store)
        extra = _conn_non_saved_secrets(conn, *extra_urls)
        if extra:
            stack.enter_context(output_masks.values_scope(extra))
        yield


def _mask_nested(obj: Any) -> Any:
    if isinstance(obj, str):
        return output_masks.mask(obj)
    if isinstance(obj, list):
        return [_mask_nested(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _mask_nested(v) for k, v in obj.items()}
    return obj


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

    def _policy():
        srv = server.default_scan_cfg if isinstance(server.default_scan_cfg, dict) else {}
        return llm_privacy.build_policy(
            srv.get("llm_send_policy"),
            srv.get("allow_external_llm", False),
            srv.get("allowed_llm_endpoints"),
        )

    def _effective_snapshot(settings_llm: Any = None):
        raw = server._load_settings().get("llm") if settings_llm is None else settings_llm
        corrupt = server._settings_path().with_suffix(".json.corrupt").exists()
        return llm_profiles.resolve_llm_config(
            yaml_cfg(), os.environ, raw, request=None, corrupt_backup=corrupt
        )

    def _effective_conn_map(settings_llm: Any = None) -> tuple[dict[str, dict], set[str]]:
        op_by_id = op_map()
        loaded = rules.load_saved_llm(server._load_settings().get("llm") if settings_llm is None else settings_llm)
        eff: dict[str, dict] = {cid: dict(c) for cid, c in op_by_id.items()}
        for conn in loaded.connections:
            if conn["id"] not in eff:
                eff[conn["id"]] = {**conn, "source": "saved"}
        enabled = {cid for cid, c in eff.items() if c.get("enabled", True)}
        # default が未定義のときは内蔵 default を有効接続として扱う。
        if "default" not in eff:
            snap = _effective_snapshot(settings_llm)
            def_c = snap.get_connection("default")
            if def_c is not None and def_c.enabled:
                eff["default"] = {
                    "id": "default", "provider": def_c.raw_provider, "base_url": def_c.base_url,
                    "model": def_c.model, "enabled": True, "source": def_c.source,
                }
                enabled.add("default")
        return eff, enabled

    def describe() -> dict:
        op_list = rules.operator_connections(yaml_cfg(), os.environ)
        op_by_id = {c["id"]: c for c in op_list}
        raw_llm = server._load_settings().get("llm")
        loaded = rules.load_saved_llm(raw_llm)
        snap = _effective_snapshot(raw_llm)
        cpath = server._settings_path().with_name(llm_cache.CACHE_FILENAME)
        all_secrets: list[str] = []
        for sc in loaded.connections:
            all_secrets.extend(rules.saved_secrets_of(sc))
            all_secrets.extend(_url_secret_values(sc.get("base_url", "")))
        for c_obj in snap.connections:
            if not c_obj.saved:
                all_secrets.extend(_conn_non_saved_secrets(c_obj))
        with output_masks.values_scope(_expand_secret_variants(all_secrets)):
            items, notices = list(op_list), []
            for entry in items:
                if cpath.is_file():
                    fp = llm_cache.connection_fingerprint(
                        llm_endpoint.canonical_provider(str(entry.get("provider") or "")),
                        str(entry.get("base_url") or ""),
                    )
                    cached = llm_cache.get_connection_state(entry["id"], 0, fingerprint=fp, path=cpath)
                    if cached is not None:
                        entry["cache"] = _mask_nested(cached)
            for conn in loaded.connections:
                shadow = op_by_id[conn["id"]]["source"] if conn["id"] in op_by_id else ""
                entry = rules.public_connection_dict(conn, source="saved", readonly=False, shadowed_by=shadow)
                if cpath.is_file():
                    fp = llm_cache.connection_fingerprint(
                        llm_endpoint.canonical_provider(str(conn.get("provider") or "")),
                        str(conn.get("base_url") or ""),
                    )
                    cached = llm_cache.get_connection_state(conn["id"], conn["revision"], fingerprint=fp, path=cpath)
                    if cached is not None:
                        entry["cache"] = _mask_nested(cached)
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
            roles_pub = snap.to_public_dict(policy=_policy(), all_roles=True)["roles"]
            roles_cfg = {**_roles_dict(loaded), "revision": loaded.roles_revision}
            return _mask_nested({
                "connections": items, "roles": roles_pub, "roles_config": roles_cfg,
                "limits": {"budget": dict(loaded.budget), "revision": loaded.limits_revision},
                "usable": loaded.usable, "notices": notices,
                "has_assignments": any(bool(section.get(key)) for section in
                    (raw_llm if isinstance(raw_llm, dict) else {}, yaml_cfg()) for key in
                    ("connections", "role_connections", "models", "disabled_roles", "params",
                     "fallback_connections", "role_fallbacks", "on_llm_exhausted", "budget")),
            })

    def review(conn: dict, existing: dict | None, confirm, *, copy_secret: bool = False, has_secret: bool = False):
        saved_llm = server._load_settings().get("llm")
        impacts = (rules.connection_usage_impacts(conn["id"], yaml_cfg(), server.list_schedules(), saved_llm=saved_llm)
                   if existing else [])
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
            base["llm_budget"], req["llm_budget"] = _limit_values(existing), _limit_values(conn)
        return missing_confirmations(req, base, confirm), impacts

    def _limit_values(conn: dict) -> dict:
        return {"rpm": conn.get("rpm"), "tpm": conn.get("tpm"), **(conn.get("budget") or {})}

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
            impacts = rules.connection_usage_impacts(
                conn_id, yaml_cfg(), server.list_schedules(), saved_llm=server._load_settings().get("llm")
            )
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
                **{k: source[k] for k in llm_profiles.LIMIT_KEYS if k in source},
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

    # ── 役割・パラメータ・フォールバック保存 ──────────────────────────────

    def _external_fallback_ids(fb_conns, role_fbs, eff_conns: dict[str, dict]) -> list[str]:
        ids: list[str] = []
        all_ids: list[str] = list(fb_conns or ())
        if isinstance(role_fbs, dict):
            for vals in role_fbs.values():
                if isinstance(vals, (list, tuple)):
                    all_ids.extend(vals)
        for cid in all_ids:
            c = eff_conns.get(cid)
            if c and rules.is_external_base_url(str(c.get("provider") or ""), str(c.get("base_url") or "")) and cid not in ids:
                ids.append(cid)
        return sorted(ids)

    def _roles_warnings(preview: dict, prev_loaded: rules.LoadedSavedLLM, eff_conns: dict[str, dict], confirm) -> list[dict]:
        old_ext = _external_fallback_ids(prev_loaded.fallback_connections, dict(prev_loaded.role_fallbacks), eff_conns)
        new_ext = _external_fallback_ids(preview["fallback_connections"], preview["role_fallbacks"], eff_conns)
        warnings = missing_confirmations(
            {"llm_external_fallback": new_ext},
            {"llm_external_fallback": old_ext},
            confirm,
        )
        enabled_now = {cid for cid, c in eff_conns.items() if c.get("enabled", True)}
        for role, cid in sorted((preview.get("role_connections") or {}).items()):
            if cid not in enabled_now:
                warnings.append({
                    "key": "role_connection_missing",
                    "role": role,
                    "connection_id": cid,
                    "reason": f"役割 '{role}' が参照する接続 '{cid}' は存在しないか無効です（この役割は実行されません）。",
                })
        for cid in preview.get("fallback_connections") or ():
            if cid not in enabled_now:
                warnings.append({
                    "key": "fallback_connection_missing",
                    "connection_id": cid,
                    "reason": f"fallback_connections に含まれる接続 '{cid}' は存在しないか無効です。",
                })
        for role, cids in sorted((preview.get("role_fallbacks") or {}).items()):
            for cid in cids:
                if cid not in enabled_now:
                    warnings.append({
                        "key": "fallback_connection_missing",
                        "role": role,
                        "connection_id": cid,
                        "reason": f"role_fallbacks.{role} に含まれる接続 '{cid}' は存在しないか無効です。",
                    })
        cpath = server._settings_path().with_name(llm_cache.CACHE_FILENAME)
        for role, pdict in (preview.get("params") or {}).items():
            if not pdict.get("reasoning_effort"):
                continue
            cid = (preview.get("role_connections") or {}).get(role, "default")
            conn = eff_conns.get(cid)
            canon = llm_endpoint.canonical_provider(str(conn.get("provider") or "")) if conn else ""
            if canon in ("claude", "ollama", "gemini"):
                warnings.append({
                    "key": "reasoning_effort_unsupported",
                    "role": role,
                    "reason": f"役割 '{role}' の接続先（{canon}）は reasoning_effort を送信しないため無視されます。",
                })
            elif conn and cpath.is_file():
                model = str((preview.get("models") or {}).get(role) or conn.get("model") or "")
                rev = int(conn.get("revision") or 0) if conn.get("source") == "saved" else 0
                fp = llm_cache.connection_fingerprint(canon, str(conn.get("base_url") or ""))
                caps = llm_cache.get_model_capabilities(cid, rev, model, fingerprint=fp, path=cpath)
                if caps["reasoning_effort"]["state"] == "unsupported":
                    warnings.append({
                        "key": "reasoning_effort_unsupported",
                        "role": role,
                        "reason": f"役割 '{role}' のモデル '{model}' は reasoning_effort 非対応と記録されているため送信しません。",
                    })
        return warnings

    def _roles_dict(loaded: rules.LoadedSavedLLM) -> dict[str, Any]:
        return {
            "role_connections": dict(loaded.role_connections),
            "models": dict(loaded.models),
            "disabled_roles": list(loaded.disabled_roles),
            "params": {k: dict(v) for k, v in loaded.params.items()},
            "fallback_connections": list(loaded.fallback_connections),
            "role_fallbacks": {k: list(v) for k, v in loaded.role_fallbacks.items()},
            "on_llm_exhausted": loaded.on_llm_exhausted,
        }

    def _probe_exc_response(conn_id: str, rev: int, t0: float, auth_ok: bool, exc: Exception, cpath, *, manual: bool = False, fp: str = ""):
        import httpx as _httpx
        ms = int((time.monotonic() - t0) * 1000)
        extra = {"manual_input_allowed": True} if manual else {}
        if isinstance(exc, llm_gate.LLMDenied):
            cached = llm_cache.update_connection_status(
                conn_id, rev, status="unknown", latency_ms=ms, auth_configured=auth_ok,
                error_kind=f"denied:{exc.reason}", fingerprint=fp, path=cpath)
            return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "reason": exc.reason, **extra, **cached}), status_code=403)
        if isinstance(exc, llm_gate.LLMRedirect):
            cached = llm_cache.update_connection_status(
                conn_id, rev, status="unknown", latency_ms=ms, auth_configured=auth_ok,
                error_kind="redirect", fingerprint=fp, path=cpath)
            return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "status_code": exc.status_code, **extra, **cached}), status_code=502)
        st, ek = llm_cache.status_from_http(None, timed_out=isinstance(exc, _httpx.TimeoutException))
        cached = llm_cache.update_connection_status(
            conn_id, rev, status=st, latency_ms=ms, auth_configured=auth_ok, error_kind=ek, fingerprint=fp, path=cpath)
        return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "reason": ek, **extra, **cached}), status_code=502)

    @router.post("/roles")
    async def save_roles(request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
            check = _parse_check(body, request.query_params)
            req_rev = _parse_revision(body.get("revision")) if body.get("revision") is not None else None
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        payload = {k: v for k, v in body.items() if k not in ("check", "confirm")}
        raw_llm = server._load_settings().get("llm")
        loaded = rules.load_saved_llm(raw_llm)
        if req_rev is not None and req_rev != loaded.roles_revision:
            return _err(_STALE, 409)
        eff_conns, enabled_ids = _effective_conn_map(raw_llm)
        try:
            preview = rules.validate_saved_roles_config(
                payload, existing=_roles_dict(loaded) if loaded.has_role_settings else None,
                enabled_ids=enabled_ids, effective_connections=eff_conns, high_water_revision=loaded.roles_revision,
            )
        except rules.ValidationError as exc:
            return _err(str(exc), 400)
        warnings = _roles_warnings(preview, loaded, eff_conns, _confirm_list(body.get("confirm")))
        if check:
            return JSONResponse({"warnings": warnings})

        def mutate(settings: dict) -> dict:
            llm_obj, _raw_conns, _revs = _llm_section(settings)
            cur = rules.load_saved_llm(settings.get("llm"))
            if req_rev is not None and req_rev != cur.roles_revision:
                raise _ApiError(_STALE, 409)
            eff_now, en_now = _effective_conn_map(settings.get("llm"))
            validated = rules.validate_saved_roles_config(
                payload, existing=_roles_dict(cur) if cur.has_role_settings else None,
                enabled_ids=en_now, effective_connections=eff_now, high_water_revision=cur.roles_revision,
            )
            for k in ("role_connections", "models", "disabled_roles", "params",
                      "fallback_connections", "role_fallbacks", "roles_revision"):
                llm_obj[k] = validated[k]
            if "on_llm_exhausted" in validated:
                llm_obj["on_llm_exhausted"] = validated["on_llm_exhausted"]
            else:
                llm_obj.pop("on_llm_exhausted", None)
            settings["llm"] = llm_obj
            return validated

        saved_roles, failed = _apply(server, mutate, "役割設定の保存に失敗しました。")
        if failed is not None:
            return failed
        server._audit("llm_roles_update", server._client_ip(request), f"rev={saved_roles['roles_revision']}")
        snap = _effective_snapshot()
        return JSONResponse({
            "status": "ok",
            "roles": snap.to_public_dict(policy=_policy(), all_roles=True)["roles"],
            "roles_config": {
                **{k: saved_roles[k] for k in ("role_connections", "models", "disabled_roles",
                                               "params", "fallback_connections", "role_fallbacks")},
                "on_llm_exhausted": saved_roles.get("on_llm_exhausted"),
                "revision": saved_roles["roles_revision"],
            },
            **({"warnings": warnings} if warnings else {}),
        })

    @router.post("/limits")
    async def save_limits(request: Request):
        """検査全体の LLM の上限（``budget``）を保存する。null か空で解除。接続ごとの上限は接続の保存で指定する。"""
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
            check = _parse_check(body, request.query_params)
            req_rev = _parse_revision(body.get("revision")) if body.get("revision") is not None else None
            rules._reject_env_and_unknown_keys(body, _LIMITS_INPUT_KEYS)
            if "budget" not in body:
                raise _ApiError("budget を指定してください（解除は null）。", 400)
            budget = llm_profiles.parse_budget(body["budget"])
        except _ApiError as exc:
            return _err(exc.message, exc.status)
        except ValueError as exc:
            return _err(str(exc), 400)
        loaded = rules.load_saved_llm(server._load_settings().get("llm"))
        if req_rev is not None and req_rev != loaded.limits_revision:
            return _err(_STALE, 409)
        warnings = missing_confirmations(
            {"llm_budget": budget}, {"llm_budget": dict(loaded.budget)}, _confirm_list(body.get("confirm")))
        if check:
            return JSONResponse({"warnings": warnings})

        def mutate(settings: dict) -> int:
            llm_obj, _raw_conns, _revs = _llm_section(settings)
            cur = rules.load_saved_llm(settings.get("llm"))
            if req_rev is not None and req_rev != cur.limits_revision:
                raise _ApiError(_STALE, 409)
            revision = cur.limits_revision + (budget != dict(cur.budget))
            if budget:
                llm_obj["budget"] = budget
            else:
                llm_obj.pop("budget", None)
            llm_obj["limits_revision"] = revision
            settings["llm"] = llm_obj
            return revision

        revision, failed = _apply(server, mutate, "上限の保存に失敗しました。")
        if failed is not None:
            return failed
        server._audit("llm_limits_update", server._client_ip(request), f"rev={revision}")
        return JSONResponse({"status": "ok", "budget": budget, "revision": revision,
                             **({"warnings": warnings} if warnings else {})})

    # ── 接続単位の test / models / infer ──────────────────────────────────

    def _resolve_target_connection(conn_id: str):
        raw_llm = server._load_settings().get("llm")
        loaded = rules.load_saved_llm(raw_llm)
        corrupt = server._settings_path().with_suffix(".json.corrupt").exists()
        if any(str(e.get("id") or "").strip() == conn_id for e in loaded.errors):
            return None, None, None, _err("指定された接続は設定が読めないため実行できません。", 400)
        snap = llm_profiles.resolve_llm_config(yaml_cfg(), os.environ, raw_llm, request=None, corrupt_backup=corrupt)
        conn = snap.get_connection(conn_id)
        if conn is None:
            if any(c["id"] == conn_id and not c.get("enabled", True) for c in loaded.connections):
                return None, None, None, _err("指定された接続は無効のため実行できません。", 400)
            return None, None, None, _err("接続が見つかりません。", 404)
        if not conn.enabled:
            return None, None, None, _err("指定された接続は無効のため実行できません。", 400)
        store = llm_gate.RuntimeSecretStore.snapshot_from_saved(loaded.connections) if (conn.saved and loaded.connections) else None
        return conn, store, snap, None

    def _conn_spec_and_headers(conn: llm_profiles.LLMConnection, store, url: str, extra_headers: dict | None = None):
        if conn.saved and store is not None:
            spec = llm_gate.spec_for_saved(conn, store)
            auth_ok = conn.auth_type == "none" or conn.api_key_set
            headers = llm_gate.apply_saved_headers(spec, store, url, extra_headers) if auth_ok else {}
            return spec, headers, auth_ok, (min(8.0, float(spec.timeout)) if spec.timeout is not None else 8.0), spec.tls_verify
        api_key = llm_profiles.resolve_connection_api_key(conn)
        spec = llm_gate.spec_for(
            conn.provider, connection_id=conn.id,
            openai_base_url=conn.base_url if conn.provider == "openai" else "",
            ollama_url=conn.base_url if conn.provider == "ollama" else "", api_key=api_key,
        )
        headers = dict(extra_headers or {})
        if conn.provider == "openai" and api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        elif conn.provider == "claude" and api_key:
            headers["x-api-key"] = api_key
        auth_ok = True if conn.provider == "ollama" else bool(api_key)
        return spec, headers, auth_ok, 8.0, True

    @router.post("/connections/{conn_id}/test")
    async def test_connection_by_id(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        conn, store, _snap, err = _resolve_target_connection(conn_id)
        if err is not None:
            return err
        cpath, policy, canon, rev = server._settings_path().with_name(llm_cache.CACHE_FILENAME), _policy(), conn.provider, (conn.revision if conn.saved else 0)
        fp = llm_cache.connection_fingerprint(canon, conn.base_url)
        endpoint = llm_profiles._probe_endpoint_for_conn(conn)
        decision = llm_privacy.evaluate_egress_policy(policy, provider=conn.raw_provider, endpoint=endpoint)
        server._audit("llm_connection_test", server._client_ip(request), f"id={conn_id} allowed={decision.allowed}")
        with _secret_mask_scope(conn, store, endpoint):
            if not decision.allowed:
                cached = llm_cache.update_connection_status(conn_id, rev, status="unknown", error_kind=f"denied:{decision.reason}", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "destination": decision.destination, "reason": decision.reason, **cached}), status_code=403)
            t0 = time.monotonic()
            extra = {"anthropic-version": "2023-06-01"} if canon == "claude" else None
            try:
                spec, headers, auth_ok, timeout, verify = _conn_spec_and_headers(conn, store, endpoint, extra)
            except llm_gate.LLMDenied as exc:
                return _probe_exc_response(conn_id, rev, t0, True, exc, cpath, fp=fp)
            if not auth_ok:
                cached = llm_cache.update_connection_status(conn_id, rev, status="auth_error", latency_ms=0, auth_configured=False, error_kind="missing_api_key", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "reason": "missing_api_key", **cached}), status_code=400)
            if canon == "gemini" or (canon == "claude" and not conn.saved):
                # 通信せずに成功を返さない（未確認と理由を返す）。
                cached = llm_cache.update_connection_status(
                    conn_id, rev, status="unknown", latency_ms=None,
                    auth_configured=True, error_kind="probe_not_supported", fingerprint=fp, path=cpath,
                )
                return JSONResponse(_mask_nested({
                    "ok": False, "connection_id": conn_id, "reason": "probe_not_supported",
                    "destination": decision.destination, **cached,
                }))
            op = "GET /api/tags" if canon == "ollama" else ("GET /v1/models" if canon == "claude" else "GET /models")
            try:
                with llm_gate.bind_spec(spec, purpose="settings_probe", policy=policy, operation=op):
                    async with llm_gate.async_client(timeout=timeout, verify=verify) as client:
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                st, ek = llm_cache.status_from_http(resp.status_code)
                cached = llm_cache.update_connection_status(conn_id, rev, status=st, latency_ms=int((time.monotonic() - t0) * 1000), auth_configured=auth_ok, error_kind=ek, fingerprint=fp, path=cpath)
                ok = resp.status_code == 200
                return JSONResponse(_mask_nested({"ok": ok, "connection_id": conn_id, "status_code": resp.status_code, "destination": decision.destination, **cached}), status_code=200 if ok else 502)
            except Exception as exc:
                return _probe_exc_response(conn_id, rev, t0, auth_ok, exc, cpath, fp=fp)

    @router.post("/connections/{conn_id}/models")
    async def fetch_connection_models(conn_id: str, request: Request):
        if refused := not_serve():
            return refused
        conn, store, snap, err = _resolve_target_connection(conn_id)
        if err is not None:
            return err
        cpath, policy, canon, rev = server._settings_path().with_name(llm_cache.CACHE_FILENAME), _policy(), conn.provider, (conn.revision if conn.saved else 0)
        fp = llm_cache.connection_fingerprint(canon, conn.base_url)
        endpoint = llm_profiles._probe_endpoint_for_conn(conn)
        decision = llm_privacy.evaluate_egress_policy(policy, provider=conn.raw_provider, endpoint=endpoint)
        server._audit("llm_models_fetch", server._client_ip(request), f"id={conn_id} allowed={decision.allowed}")
        with _secret_mask_scope(conn, store, endpoint):
            if canon in ("claude", "gemini"):
                auth_ok = (conn.auth_type == "none" or conn.api_key_set) if conn.saved else bool(llm_profiles.resolve_connection_api_key(conn))
                cached = llm_cache.update_connection_status(conn_id, rev, status="unknown", latency_ms=0, models=[], auth_configured=auth_ok, error_kind="discovery_not_supported", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "manual_input_allowed": True, "reason": "discovery_not_supported", "destination": decision.destination, **cached}))
            if not decision.allowed:
                cached = llm_cache.update_connection_status(conn_id, rev, status="unknown", error_kind=f"denied:{decision.reason}", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "manual_input_allowed": True, "reason": decision.reason, **cached}), status_code=403)
            t0 = time.monotonic()
            try:
                spec, headers, auth_ok, timeout, verify = _conn_spec_and_headers(conn, store, endpoint)
            except llm_gate.LLMDenied as exc:
                return _probe_exc_response(conn_id, rev, t0, True, exc, cpath, manual=True, fp=fp)
            if not auth_ok:
                cached = llm_cache.update_connection_status(conn_id, rev, status="auth_error", latency_ms=0, auth_configured=False, error_kind="missing_api_key", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "manual_input_allowed": True, "reason": "missing_api_key", **cached}), status_code=400)
            op = "GET /api/tags" if canon == "ollama" else "GET /models"
            try:
                with llm_gate.bind_spec(spec, purpose="settings_probe", policy=policy, operation=op):
                    async with llm_gate.async_client(timeout=timeout, verify=verify) as client:
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                ms = int((time.monotonic() - t0) * 1000)
                if resp.status_code != 200:
                    st, ek = llm_cache.status_from_http(resp.status_code)
                    cached = llm_cache.update_connection_status(conn_id, rev, status=st, latency_ms=ms, auth_configured=auth_ok, error_kind=ek, fingerprint=fp, path=cpath)
                    return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "manual_input_allowed": True, "status_code": resp.status_code, **cached}), status_code=502)
                data = resp.json()
                raw_list = ([str(m.get("name")) for m in (data.get("models") or []) if isinstance(m, dict) and m.get("name")]
                            if canon == "ollama" else [str(m.get("id")) for m in (data.get("data") or []) if isinstance(m, dict) and m.get("id")])
                # 500 件上限で切る前の全一覧で「選んだモデルが一覧に無い」警告を判定する。
                full_models = [llm_cache._safe_str(m, llm_cache.MAX_MODEL_LEN) for m in raw_list]
                full_models = [m for m in full_models if m]
                st, ek = llm_cache.status_from_http(200, model_count=len(full_models))
                cached = llm_cache.update_connection_status(
                    conn_id, rev, status=st, latency_ms=ms, models=full_models,
                    model_count=len(full_models), auth_configured=auth_ok, error_kind=ek, fingerprint=fp, path=cpath,
                )
                warnings = llm_cache.find_missing_selected_models(
                    conn_id, full_models, connection_model=conn.model,
                    role_connections=dict(snap.role_connections), role_models=dict(snap.role_models),
                )
                return JSONResponse(_mask_nested({
                    "ok": True, "connection_id": conn_id, "manual_input_allowed": True,
                    "destination": decision.destination, **cached, **({"warnings": warnings} if warnings else {}),
                }))
            except Exception as exc:
                return _probe_exc_response(conn_id, rev, t0, auth_ok, exc, cpath, manual=True, fp=fp)

    @router.post("/connections/{conn_id}/infer")
    async def infer_connection_test(conn_id: str, request: Request):
        """利用者が明示したときだけ実行する最小推論・能力テスト（固定文・max_output<=8・検査データなし）。"""
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request, optional=True)
            rules._reject_env_and_unknown_keys(body, _INFER_INPUT_KEYS)
        except (_ApiError, rules.ValidationError) as exc:
            return _err(str(exc), getattr(exc, "status", 400))
        conn, store, _snap, err = _resolve_target_connection(conn_id)
        if err is not None:
            return err
        canon, rev = conn.provider, (conn.revision if conn.saved else 0)
        fp = llm_cache.connection_fingerprint(canon, conn.base_url)
        cpath, policy = server._settings_path().with_name(llm_cache.CACHE_FILENAME), _policy()
        try:
            raw_model = body.get("model")
            model = (rules._check_str(raw_model, "model", max_len=rules.MAX_MODEL_LEN)
                     if raw_model not in (None, "") else (conn.model or llm_profiles.DEFAULT_MODELS.get(canon, "")))
            if not model:
                raise rules.ValidationError("テスト対象の model を指定してください。")
            if canon == "gemini" and not rules._GEMINI_MODEL_RE.fullmatch(model):
                raise rules.ValidationError("gemini の model 形式が不正です。")
            raw_probes = body.get("capabilities") or []
            if not isinstance(raw_probes, list) or any(not isinstance(p, str) or p not in _INFER_PROBES for p in raw_probes):
                raise rules.ValidationError("capabilities は streaming / reasoning_effort / vision の配列で指定してください。")
        except rules.ValidationError as exc:
            return _err(str(exc), 400)

        max_out = min(_INFER_MAX_OUTPUT, int(conn.max_output)) if conn.max_output is not None else _INFER_MAX_OUTPUT
        extra_hdrs = {"anthropic-version": "2023-06-01"} if canon == "claude" else None
        is_official_oai = llm_client.is_official_openai_base(conn.base_url) if canon == "openai" else False
        inf_body, inf_sent = llm_client.build_provider_payload(
            canon, model, _INFER_PROMPT,
            max_output=max_out, temperature=None, stream=False, is_official_openai=is_official_oai,
        )
        if canon == "openai":
            inf_url = llm_endpoint.chat_completions_url(conn.base_url)
        elif canon == "claude":
            base_c = (conn.base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
            inf_url = f"{base_c}/v1/messages"
        elif canon == "gemini":
            base_g = conn.base_url.rstrip("/") if conn.saved else llm_gate.GEMINI_BASE
            key_g = "" if conn.saved else (llm_profiles.resolve_connection_api_key(conn) or "")
            inf_url = f"{base_g}/v1beta/models/{model}:generateContent" + ("" if conn.saved else f"?key={key_g}")
        else:
            inf_url = f"{conn.base_url.rstrip('/')}/api/generate"

        decision = llm_privacy.evaluate_egress_policy(policy, provider=conn.raw_provider, endpoint=inf_url.split("?")[0])
        server._audit("llm_infer_test", server._client_ip(request), f"id={conn_id} allowed={decision.allowed}")
        with _secret_mask_scope(conn, store, inf_url):
            if not decision.allowed:
                cached = llm_cache.update_connection_status(conn_id, rev, status="unknown", error_kind=f"denied:{decision.reason}", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "reason": decision.reason, **cached}), status_code=403)
            t0, cap_updates = time.monotonic(), {}
            try:
                spec, headers, auth_ok, timeout, verify = _conn_spec_and_headers(conn, store, inf_url, extra_hdrs)
            except llm_gate.LLMDenied as exc:
                return _probe_exc_response(conn_id, rev, t0, True, exc, cpath, fp=fp)
            if not auth_ok:
                cached = llm_cache.update_connection_status(conn_id, rev, status="auth_error", latency_ms=0, auth_configured=False, error_kind="missing_api_key", fingerprint=fp, path=cpath)
                return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "reason": "missing_api_key", **cached}), status_code=400)
            op = llm_gate.INFERENCE[canon]
            # 検査・対話と同じ接続の同時実行枠。送信ごとに取って返す（入れ子にしない）。
            slot = (llm_gate.connection_semaphore(conn.id, conn.revision, max(1, int(conn.concurrency)))
                    if conn.saved and conn.concurrency is not None else contextlib.nullcontext())

            @contextlib.asynccontextmanager
            async def reserve():
                # 画面のテストは代わりの接続が無くても長く待たせない（枠が無ければ断る）。
                with llm_budget.patience(llm_budget.FALLBACK_PATIENCE_SECONDS):
                    async with llm_budget.reserve(
                            conn, None, provider=canon, base_url=conn.base_url, model=model,
                            input_tokens=llm_budget.estimate_input_tokens(_INFER_PROMPT), output_tokens=max_out):
                        yield

            @contextlib.asynccontextmanager
            async def reserve_in_slot():
                async with slot, reserve():
                    yield

            async def send(payload):
                async with reserve_in_slot():
                    with llm_gate.bind_spec(spec, purpose="infer_test", policy=policy, operation=op):
                        async with llm_gate.async_client(timeout=timeout, verify=verify) as client:
                            reply = await client.post(inf_url, headers=headers, json=payload, follow_redirects=False)
                    if reply.status_code == 200:
                        with contextlib.suppress(ValueError):
                            llm_budget.note_usage(canon, reply.json())
                return reply

            try:
                resp = await send(inf_body)
                # OpenAI 互換で max_tokens ⇔ max_completion_tokens が 400 のときだけ 1 回付け替える。
                if resp.status_code == 400 and canon == "openai":
                    act = llm_client.detect_unsupported_param_400(400, resp.text, inf_sent, provider="openai")
                    if act is not None and act[0] in ("swap_max_completion_tokens", "swap_max_tokens"):
                        swap_mct = act[0] == "swap_max_completion_tokens"
                        inf_body, _ = llm_client.build_provider_payload(
                            "openai", model, _INFER_PROMPT,
                            max_output=max_out, temperature=None, stream=False,
                            use_max_completion_tokens=swap_mct, is_official_openai=is_official_oai,
                        )
                        resp = await send(inf_body)
                ms = int((time.monotonic() - t0) * 1000)
                st, ek = llm_cache.status_from_http(resp.status_code)
                cached = llm_cache.update_connection_status(conn_id, rev, status=st, latency_ms=ms, auth_configured=auth_ok, error_kind=ek, fingerprint=fp, path=cpath)
                if resp.status_code != 200:
                    return JSONResponse(_mask_nested({"ok": False, "connection_id": conn_id, "model": model, "status_code": resp.status_code, **cached}), status_code=502)
                for probe in raw_probes:
                    if probe == "reasoning_effort" and canon == "openai":
                        re_body, _ = llm_client.build_provider_payload(
                            "openai", model, _INFER_PROMPT,
                            max_output=max_out, temperature=None, reasoning_effort="low",
                            stream=False, is_official_openai=is_official_oai,
                        )
                        try:
                            r2 = await send(re_body)
                            if r2.status_code == 200:
                                cap_updates["reasoning_effort"] = {"state": "supported", "source": "infer_test"}
                            elif r2.status_code == 400 and llm_client.detect_unsupported_param_400(
                                400, r2.text, {"reasoning_effort"}, provider="openai"
                            ):
                                cap_updates["reasoning_effort"] = {"state": "unsupported", "source": "infer_test"}
                        except Exception:
                            pass
                    elif probe == "streaming" and canon in ("openai", "ollama"):
                        try:
                            async with reserve_in_slot():
                                with llm_gate.bind_spec(spec, purpose="infer_test", policy=policy, operation=op):
                                    async with llm_gate.async_client(timeout=timeout, verify=verify) as client:
                                        async with client.stream("POST", inf_url, headers=headers, json={**inf_body, "stream": True}, follow_redirects=False) as r2:
                                            if r2.status_code == 200:
                                                cap_updates["streaming"] = {"state": "supported", "source": "infer_test"}
                                            elif r2.status_code == 400:
                                                err_txt = (await r2.aread()).decode("utf-8", "replace")
                                                if (not llm_client.is_content_refusal(400, err_txt)
                                                        and "stream" in err_txt.lower()
                                                        and llm_client._UNSUPPORTED_PARAM_HINT.search(err_txt)):
                                                    cap_updates["streaming"] = {"state": "unsupported", "source": "infer_test"}
                        except Exception:
                            pass
                    elif probe == "vision" and canon == "ollama" and (spec.allowed_ops is None or "POST /api/show" in spec.allowed_ops):
                        show_url = f"{spec.base_url.rstrip('/')}/api/show"
                        show_hdrs = llm_gate.apply_saved_headers(spec, store, show_url) if (conn.saved and store is not None) else {}
                        try:
                            async with slot:
                                with llm_gate.bind_spec(spec, purpose="infer_test", policy=policy, operation="POST /api/show"):
                                    async with llm_gate.async_client(timeout=timeout, verify=verify) as client:
                                        r2 = await client.post(show_url, headers=show_hdrs, json={"model": model}, follow_redirects=False)
                            if r2.status_code == 200:
                                caps_list = r2.json().get("capabilities")
                                # 能力の一覧を返さないサーバーには問い合わせていないのと同じ（記録しない）。
                                if isinstance(caps_list, list) and caps_list:
                                    cap_updates["vision"] = {"state": "supported" if "vision" in caps_list else "unsupported", "source": "provider_response"}
                        except Exception:
                            pass
                caps = (llm_cache.update_model_capabilities(conn_id, rev, model, cap_updates, fingerprint=fp, path=cpath)
                        if cap_updates else llm_cache.get_model_capabilities(conn_id, rev, model, fingerprint=fp, path=cpath))
                return JSONResponse(_mask_nested({
                    "ok": True, "connection_id": conn_id, "revision": rev, "model": model,
                    "status": cached["status"], "checked_at": cached["checked_at"], "latency_ms": ms,
                    "error_kind": "", "capabilities": caps, "max_output_used": max_out, "destination": decision.destination,
                }))
            except llm_budget.BudgetBlocked as exc:
                return JSONResponse({"ok": False, "connection_id": conn_id, "reason": "budget",
                                     "detail": exc.reason, **({"message": exc.detail} if exc.detail else {})},
                                    status_code=429)
            except Exception as exc:
                return _probe_exc_response(conn_id, rev, t0, auth_ok, exc, cpath, fp=fp)

    @router.post("/connections/{conn_id}/capabilities")
    async def save_connection_capabilities(conn_id: str, request: Request):
        """利用者がモデルごとの 7 能力を明示入力する（根拠 source='user'、推論テストで上書きされない）。"""
        if refused := not_serve():
            return refused
        try:
            body = await _json_obj(request)
            rules._reject_env_and_unknown_keys(body, _CAPS_INPUT_KEYS)
            req_rev = _parse_revision(body.get("revision")) if body.get("revision") is not None else None
        except (_ApiError, rules.ValidationError) as exc:
            return _err(str(exc), getattr(exc, "status", 400))
        if req_rev is None:
            return _err("revision を指定してください。", 400)
        conn, _store, _snap, err = _resolve_target_connection(conn_id)
        if err is not None:
            return err
        cur_rev = conn.revision if conn.saved else 0
        if req_rev != cur_rev:
            return _err(_STALE, 409)

        raw_models = body.get("models")
        if raw_models is None and "model" in body:
            raw_models = {body.get("model"): body.get("capabilities")}
        if not isinstance(raw_models, dict) or not raw_models:
            return _err("models（または model と capabilities）を指定してください。", 400)
        if len(raw_models) > _MAX_CAPS_MODELS:
            return _err(f"models は 1 回に {_MAX_CAPS_MODELS} 件までです。", 400)

        validated: dict[str, dict[str, dict[str, Any]]] = {}
        try:
            for raw_m, raw_caps in raw_models.items():
                m_name = rules._check_str(raw_m, "model", max_len=rules.MAX_MODEL_LEN)
                if not m_name:
                    raise rules.ValidationError("model 名は空にできません。")
                if not isinstance(raw_caps, dict) or not raw_caps:
                    raise rules.ValidationError(f"models.{m_name} はオブジェクトで指定してください。")
                m_upd: dict[str, dict[str, Any]] = {}
                for cap_name, entry in raw_caps.items():
                    if cap_name not in llm_cache.CAPABILITIES:
                        raise rules.ValidationError(f"未対応の能力キー '{cap_name}' です。")
                    if not isinstance(entry, dict):
                        raise rules.ValidationError(f"能力 '{cap_name}' はオブジェクトで指定してください。")
                    rules._reject_env_and_unknown_keys(entry, _CAP_ENTRY_KEYS)
                    state = str(entry.get("state") or "").strip()
                    val = entry.get("value")
                    if cap_name in llm_cache.NUMERIC_CAPABILITIES:
                        if state == "supported":
                            if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 10_000_000):
                                raise rules.ValidationError(f"{cap_name} が supported のときは 1〜10000000 の正の整数を指定してください。")
                        elif state == "unknown":
                            if val is not None:
                                raise rules.ValidationError(f"{cap_name} が unknown のとき value は指定できません。")
                        else:
                            raise rules.ValidationError(f"{cap_name} の state は supported（正の整数）または unknown で指定してください。")
                    else:
                        if state not in llm_cache.CAPABILITY_STATES:
                            raise rules.ValidationError(f"{cap_name} の state は supported / unsupported / unknown で指定してください。")
                        if val is not None:
                            raise rules.ValidationError(f"{cap_name} に value は指定できません。")
                    m_upd[cap_name] = {"state": state, "source": "user", "value": val}
                validated[m_name] = m_upd
        except rules.ValidationError as exc:
            return _err(str(exc), 400)

        cpath = server._settings_path().with_name(llm_cache.CACHE_FILENAME)
        fp = llm_cache.connection_fingerprint(conn.provider, conn.base_url)
        try:
            saved_caps = llm_cache.update_capabilities(
                conn_id, cur_rev, validated, fingerprint=fp, path=cpath, raise_on_error=True,
            )
        except OSError:
            return _err("能力キャッシュの保存に失敗しました。", 500)
        server._audit("llm_capabilities_update", server._client_ip(request), f"id={conn_id} rev={cur_rev}")
        return JSONResponse({
            "status": "ok", "connection_id": conn_id, "revision": cur_rev, "capabilities": saved_caps,
        })

    return router
