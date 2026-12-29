"""正常入力値の serve 専用 API。秘密の実値を読む入口は作らない。"""
from __future__ import annotations

from datetime import datetime, timezone
import asyncio
import os

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from wscan import payload_catalog as catalog
from wscan import state_paths
from wscan import test_values as rules


def test_values_router(server):
    router = APIRouter(prefix="/api/v1/settings/test-values")

    def unavailable():
        return (JSONResponse({"error": "serve でだけ使えます。"}, status_code=409)
                if server.server_configured is None else None)

    def current():
        return rules.validate(server._load_settings().get("test_values", {}))

    async def body_of(request):
        if len(await request.body()) > 1_000_000:
            raise rules.ValueErrorConfig("読み込める設定は 1 MB までです。")
        try:
            body = await request.json()
        except Exception:
            raise rules.ValueErrorConfig("JSON の形式が正しくありません。") from None
        if not isinstance(body, dict):
            raise rules.ValueErrorConfig("JSON オブジェクトで指定してください。")
        return body

    def error(exc, status=400):
        return JSONResponse({"error": str(exc)}, status_code=status)

    def audit_detail(config):
        return f"revision={config['revision']} rules={len(config['rules'])} profiles={len(config['profiles'])}"

    def store(config, revision):
        def change(settings):
            before = rules.validate(settings.get("test_values", {}))
            if type(revision) is not int or revision != before["revision"]:
                raise _Stale
            config["revision"] = revision + 1
            settings["test_values"] = config
        try:
            server._update_settings(change)
        except _Stale:
            return error("別の操作で更新されました。最新の revision でやり直してください。", 409)
        except Exception:
            return error("保存できませんでした。", 500)
        return None

    def described(config):
        payload = rules.describe(config)
        yaml_cfg = getattr(server, "yaml_test_values", None)
        payload["effective_source"] = "yaml" if yaml_cfg is not None else "saved"
        if yaml_cfg is not None:
            try:
                y = rules.validate(yaml_cfg)
                payload["yaml_active_profile"] = y.get("active_profile", "")
                payload["yaml_profiles"] = [{"id": p["id"], "name": p["name"]} for p in y.get("profiles", [])]
            except rules.ValueErrorConfig:
                pass
        return payload

    @router.get("")
    async def get_values():
        if refused := unavailable():
            return refused
        try:
            return JSONResponse(described(current()))
        except rules.ValueErrorConfig as exc:
            return error(exc, 409)

    @router.put("")
    async def save_values(request: Request):
        if refused := unavailable():
            return refused
        try:
            body = await body_of(request)
            config = rules.validate(body)
            if refused := store(config, body.get("revision")):
                return refused
            server._audit("test_values_save", server._client_ip(request), audit_detail(config))
            return JSONResponse(described(config))
        except rules.ValueErrorConfig as exc:
            return error(exc)

    @router.post("/reset")
    async def reset(request: Request):
        if refused := unavailable():
            return refused
        try:
            body = await body_of(request)
            config = current()
            kind = body.get("kind")
            if kind is None:
                config["defaults"] = {}
            elif isinstance(kind, str) and kind in rules.BUILTINS and kind != "hint.password":
                config["defaults"].pop(kind, None)
            else:
                raise rules.ValueErrorConfig("変更できない組み込み値です。")
            if refused := store(config, body.get("revision")):
                return refused
            server._audit("test_values_reset", server._client_ip(request), audit_detail(config))
            return JSONResponse(described(config))
        except rules.ValueErrorConfig as exc:
            return error(exc)

    @router.post("/preview")
    async def preview(request: Request):
        if refused := unavailable():
            return refused
        try:
            body = await body_of(request)
            config = rules.validate(body["config"]) if "config" in body else current()
            context = rules.ValueContext(**body.get("context", {}))
            if not isinstance(context.url, str) or not isinstance(context.field, str):
                raise rules.ValueErrorConfig("欄の情報が正しくありません。")
            if (any(value is not None and not isinstance(value, str) for value in
                    (context.method, context.carrier, context.type, context.json_type, context.operation))
                    or any(not isinstance(value, str) for value in
                           (context.placeholder, context.pointer, context.purpose))
                    or any(type(value) is not int for value in (context.form_index, context.index))
                    or type(context.protected) is not bool or not isinstance(context.constraints, dict)
                    or not isinstance(context.stable_parts, (list, tuple))):
                raise rules.ValueErrorConfig("欄の情報が正しくありません。")
            state = {"seed": "00" * 32, "started_at": "2000-01-01T00:00:00+00:00", "numbers": {}}
            resolver = rules.Resolver(config, state)
            resolver.secrets = {r["value"]["name"]: rules.SecretValue("preview") for _, r in resolver.rules()
                                if r["value"]["generator"] == "env"}
            kind, builtin = rules.legacy_value(context)
            result = resolver.resolve(context, builtin, kind)
            if isinstance(result["value"], rules.SecretValue):
                result["value"] = "環境変数"
            return JSONResponse(result)
        except (rules.ValueErrorConfig, TypeError, ValueError, KeyError):
            return error("プレビューの設定または欄の情報が正しくありません。")

    @router.get("/export")
    async def export():
        if refused := unavailable():
            return refused
        try:
            return JSONResponse(current(), headers={"Content-Disposition": 'attachment; filename="test-values.json"'})
        except rules.ValueErrorConfig as exc:
            return error(exc, 409)

    @router.post("/import")
    async def import_values(request: Request):
        if refused := unavailable():
            return refused
        try:
            body = await body_of(request)
            incoming = rules.validate(body.get("config"))
            before = current()
            diff = {key: before[key] != incoming[key] for key in ("defaults", "rules", "profiles", "active_profile")}
            if body.get("confirm") is not True:
                return JSONResponse({"valid": True, "revision": before["revision"], "changed": diff})
            if refused := store(incoming, body.get("revision")):
                return refused
            server._audit("test_values_import", server._client_ip(request), audit_detail(incoming))
            return JSONResponse(described(incoming))
        except rules.ValueErrorConfig as exc:
            return error(exc)

    return router


class _Stale(Exception):
    pass


class _BodyTooLarge(Exception):
    pass


class _CatalogConflict(Exception):
    def __init__(self, code: str, *, status: int = 409, extra: dict | None = None):
        super().__init__(code)
        self.code, self.status, self.extra = code, status, extra or {}


# JSON 文字列化で引用符・バックスラッシュが最大 2 倍になり、外側の封筒も付くため要求本文の上限を分ける。
MAX_CATALOG_REQUEST_BYTES = 2 * catalog.MAX_BYTES + 65_536

_CATALOG_ERRORS = {
    "payload_too_large": f"リクエスト本文が上限（{MAX_CATALOG_REQUEST_BYTES:,} bytes）を超えています。",
    "catalog_limit": "カタログ本体の大きさが上限（1,000,000 bytes）を超えています。",
    "storage_limit": "履歴を含む保存全体の大きさが上限（8 MB）を超えています。",
    "revision_conflict": "別の操作で更新されました。最新の revision でやり直してください。",
    "catalog_corrupt": "検査値カタログの保存データが壊れているか退避済みです。明示的な復旧取り込みを行ってください。",
    "preview_stale": "下見の後に元データまたは出どころが変わりました。再度下見を実行してください。",
    "preview_mismatch": "下見の内容（digest・形式・モード・revision）と一致しません。再度下見を実行してください。",
    "history_not_found": "指定された履歴 revision が見つかりません。",
    "invalid_revision": "revision は 0 以上の整数で指定してください。",
    "invalid_format": "形式は json・csv・text のいずれかを指定してください。",
    "lock_timeout": "他の設定保存が進行中のため時間切れになりました。少し待ってからやり直してください。",
    "save_failed": "保存できませんでした。",
}
_EXPORT_FORMATS = {
    "json": (catalog.export_json, "application/json; charset=utf-8", "json", "true"),
    "csv": (catalog.export_csv, "text/csv; charset=utf-8", "csv", "false"),
    "text": (catalog.export_text, "text/plain; charset=utf-8", "txt", "false"),
}


def _catalog_message(code: str) -> str:
    return _CATALOG_ERRORS.get(code, f"入力の検証に失敗しました（{code}）。")


def _available_secret_refs() -> list[str]:
    return sorted(k for k, v in os.environ.items() if k.startswith("WSCAN_TV_") and 4 <= len(v) <= 4096)


_SOURCE_CACHE: dict[tuple[str, int, int], list[dict]] = {}


def _cached_yaml(src: str, path, logical: str) -> list[dict]:
    st = path.stat()
    key = (f"{src}:{path}", st.st_mtime_ns, st.st_size)
    if key not in _SOURCE_CACHE:
        _SOURCE_CACHE[key] = [
            {k: rec[k] for k in ("source_ref", "count", "supported", "reason_code")}
            for rec in catalog.project_yaml(path.read_bytes(), source=src, path=logical, revision="builtin")
        ]
    return _SOURCE_CACHE[key]


def _cached_scanners(scanners_dir) -> list[dict]:
    files = sorted(scanners_dir.glob("*.py"))
    sig = tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    key = (str(scanners_dir), hash(sig), len(files))
    if key not in _SOURCE_CACHE:
        _SOURCE_CACHE[key] = catalog.project_scanner_sources(
            {f"wscan/scanners/{p.name}": p.read_bytes() for p in files}, revision="builtin")
    return _SOURCE_CACHE[key]


def _project_builtin_sources():
    records, counts = [], {}
    yaml_specs = (
        ("default", state_paths.INSTALL_CONFIG_DIR / "default_payloads.yaml", "config/default_payloads.yaml"),
        ("community", state_paths.readable_state_file("community_payloads.yaml"), "config/community_payloads.yaml"),
    )
    for src, path, logical in yaml_specs:
        if path.is_file():
            for rec in _cached_yaml(src, path, logical):
                s = rec["source_ref"]
                if rec["count"] is not None:
                    counts[(s["source"], s["path"], s["key"], s["digest"])] = rec["count"]
                records.append(rec)
        elif src == "community":
            records.append({
                "source_ref": {"source": "community", "revision": "builtin", "path": logical,
                               "key": "all", "ordinal": 0, "digest": "0" * 64},
                "count": None, "supported": False, "reason_code": "source_unavailable",
            })
    scanners_dir = state_paths.INSTALL_ROOT / "wscan" / "scanners"
    if scanners_dir.is_dir():
        records.extend(_cached_scanners(scanners_dir))
    summary = sorted([r["source_ref"]["source"], r["source_ref"]["path"], r["source_ref"]["key"],
                      r["source_ref"]["digest"], r["count"]] for r in records)
    return records, catalog._digest(catalog._bytes(summary)), counts


def _entry_compat_map(current: dict, source_counts: dict, secret_refs: set[str]) -> dict[str, dict]:
    out = {}
    for entry in current["entries"]:
        src_avail = sec_avail = None
        if "source_ref" in entry:
            s = entry["source_ref"]
            cnt = source_counts.get((s["source"], s["path"], s["key"], s["digest"]))
            src_avail = cnt is not None and 0 <= s["ordinal"] < cnt
        if "secret_ref" in entry:
            sec_avail = entry["secret_ref"] in secret_refs
        out[f"{entry['id']}@{entry['version']}"] = catalog.compatibility(
            entry, None, None, source_available=src_avail, secret_available=sec_avail)
    return out


def payload_catalog_router(server):
    """検査値カタログの serve 専用 API。送信・検査適用は行わない。"""
    router = APIRouter(prefix="/api/v1/settings/payload-catalog")

    def unavailable():
        return (JSONResponse({"error": "serve でだけ使えます。", "code": "serve_only"}, status_code=409)
                if server.server_configured is None else None)

    def audit_reject(request: Request, op: str, reason: str, rev=None):
        rev_s = str(rev) if type(rev) is int and rev >= 0 else "none"
        server._audit("payload_catalog_reject", server._client_ip(request),
                      f"op={op} rev={rev_s} reason={reason} result=rejected")

    def err(code: str, status: int = 400, **extra):
        return JSONResponse({"error": _catalog_message(code), "code": code, **extra}, status_code=status)

    async def read_json_body(request: Request):
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                cl_int = int(cl)
            except ValueError:
                raise catalog.CatalogError("invalid_json") from None
            if cl_int < 0 or cl_int > MAX_CATALOG_REQUEST_BYTES:
                raise _BodyTooLarge
        buf = bytearray()
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(buf) + len(chunk) > MAX_CATALOG_REQUEST_BYTES:
                raise _BodyTooLarge
            buf.extend(chunk)
        try:
            data = catalog._json(buf.decode("utf-8"))
        except UnicodeError:
            raise catalog.CatalogError("invalid_encoding") from None
        if type(data) is not dict:
            raise catalog.CatalogError("invalid_object")
        return data

    def inspect_state(settings: dict):
        backup = server._settings_path().with_suffix(".json.corrupt").exists()
        if "payload_catalog" in settings:
            try:
                return catalog.validate_store(settings["payload_catalog"]), None, backup
            except catalog.CatalogError:
                return None, "section", backup
        return (None, "file", True) if backup else (catalog.empty_store(), None, False)

    def describe(store: dict, *, backup: bool, q=None):
        sources, source_digest, source_counts = _project_builtin_sources()
        secret_refs = _available_secret_refs()
        compat = _entry_compat_map(store["current"], source_counts, set(secret_refs))
        q = q or {}
        try:
            offset = int(q["offset"]) if q.get("offset", "") != "" else 0
            limit = int(q["limit"]) if q.get("limit", "") != "" else catalog.DEFAULT_PAGE_SIZE
        except ValueError:
            raise catalog.CatalogError("invalid_integer") from None
        page = catalog.filter_entries(
            store["current"]["entries"], query=q.get("q", ""), category=q.get("category", ""),
            tag=q.get("tag", ""), purpose=q.get("purpose", ""), check=q.get("check", ""),
            source=q.get("source", ""), compatibility_filter=q.get("compatibility", ""),
            condition=q.get("condition", ""), compat_by_ref=compat, offset=offset, limit=limit)
        return {
            "schema_version": store["schema_version"], "revision": store["revision"],
            "current": store["current"], "entries_page": page, "entry_compatibility": compat,
            "sources": sources, "source_digest": source_digest, "available_secret_refs": secret_refs,
            "standard_checks": sorted(catalog.STANDARD_CHECKS), "effective_source": "saved",
            "not_applied_to_scans": True,
            "auxiliary_waves_note": (
                "既定集合は共通の標準候補列を指します。append は後ろに追加、replace はその列だけを置き換えます。"
                "adaptive・evolution・mutation・baseline・control・verify などの補助 wave は残ります。"
            ),
            "limits": {
                "max_bytes": catalog.MAX_BYTES, "max_request_bytes": MAX_CATALOG_REQUEST_BYTES,
                "max_storage_bytes": catalog.MAX_STORAGE_BYTES,
                "max_entries": catalog.MAX_ENTRIES, "max_value_bytes": catalog.MAX_VALUE_BYTES,
                "max_sets": catalog.MAX_SETS, "max_refs": catalog.MAX_REFS, "max_history": catalog.MAX_HISTORY,
            },
            "history_count": len(store["history"]),
            "next_dropped_revisions": catalog.next_dropped_revisions(store),
            "backup_present": backup,
        }

    def corrupt_response(kind: str, backup: bool):
        sources, source_digest, _ = _project_builtin_sources()
        return err(
            "catalog_corrupt", 409, corrupt=True, corrupt_kind=kind,
            backup_name="wscan_settings.json.corrupt" if backup else None,
            sources=sources, source_digest=source_digest,
            available_secret_refs=_available_secret_refs(),
            standard_checks=sorted(catalog.STANDARD_CHECKS),
            effective_source="corrupt", not_applied_to_scans=True,
        )

    def parse_import(body: dict, base_current: dict):
        fmt = body.get("format")
        if type(fmt) is not str or fmt not in ("json", "csv", "text"):
            raise catalog.CatalogError("invalid_format")
        mode = body.get("mode", "replace" if fmt == "json" else "append")
        if type(mode) is not str or mode not in ("replace", "append"):
            raise catalog.CatalogError("invalid_mode")
        raw = body.get("data")
        if fmt == "json":
            raw = catalog._bytes(raw) if type(raw) is dict else raw
            if type(raw) not in (str, bytes):
                raise catalog.CatalogError("invalid_json")
            preview = catalog.import_json(raw)
        elif fmt == "csv":
            if type(raw) is not str:
                raise catalog.CatalogError("invalid_csv")
            preview = catalog.import_csv(raw)
        else:
            if type(raw) is not str:
                raise catalog.CatalogError("invalid_text")
            preview = catalog.import_text(raw, check=body.get("check", ""), category=body.get("category", ""))
        errors = list(preview["errors"])
        merged = catalog.empty_catalog()
        if preview["valid"]:
            try:
                merged = catalog.merge_import(base_current, preview["catalog"], mode=mode)
            except catalog.CatalogError as exc:
                errors.append({"line": exc.line, "code": str(exc)})
        return fmt, mode, preview, merged, errors

    async def handle_mutation(request: Request, op: str, fn, audit_action: str | None = None):
        if refused := unavailable():
            return refused
        rev_box = [None]
        client_ip = server._client_ip(request)
        try:
            body = await read_json_body(request)
            rev_box[0] = body.get("revision")
            # 読み書き・検証・ロック待ちをスレッドへ逃がし、本文受信と監査はイベントループに残す。
            response, audit_detail = await asyncio.to_thread(fn, body, client_ip or "local")
            if audit_detail is not None:
                if audit_action == "save":
                    server._audit("payload_catalog_save", client_ip, audit_detail)
                elif audit_action == "restore":
                    server._audit("payload_catalog_restore", client_ip, audit_detail)
                elif audit_action == "import":
                    server._audit("payload_catalog_import", client_ip, audit_detail)
            return response
        except _BodyTooLarge:
            audit_reject(request, op, "payload_too_large")
            return err("payload_too_large", 413)
        except _CatalogConflict as exc:
            audit_reject(request, op, exc.code, rev_box[0])
            return err(exc.code, exc.status, **exc.extra)
        except catalog.CatalogError as exc:
            audit_reject(request, op, str(exc), rev_box[0])
            return err(str(exc), 400)
        except TimeoutError:
            audit_reject(request, op, "lock_timeout", rev_box[0])
            return err("lock_timeout", 503)
        except Exception:
            audit_reject(request, op, "save_failed", rev_box[0])
            return err("save_failed", 500)

    @router.get("")
    async def get_catalog(request: Request):
        if refused := unavailable():
            return refused
        q = dict(request.query_params)
        try:
            def _load():
                store, kind, backup = inspect_state(server._load_settings())
                if kind is not None:
                    return corrupt_response(kind, backup)
                return JSONResponse(describe(store, backup=backup, q=q))

            return await asyncio.to_thread(_load)
        except catalog.CatalogError as exc:
            audit_reject(request, "get", str(exc))
            return err(str(exc), 400)

    @router.put("")
    async def save_catalog(request: Request):
        def run(body, actor):
            catalog._object(body, ("revision", "current"))
            req_rev = body["revision"]
            if type(req_rev) is not int or req_rev < 0:
                raise catalog.CatalogError("invalid_revision")
            next_cur = catalog.validate(body["current"])
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            saved = {}

            def change(settings):
                store, kind, backup = inspect_state(settings)
                if kind is not None:
                    raise _CatalogConflict("catalog_corrupt")
                if req_rev != store["revision"]:
                    raise _CatalogConflict("revision_conflict", extra={"current_revision": store["revision"]})
                ns, _ = catalog.commit_store(store, next_cur, expected_revision=req_rev,
                                             actor=actor, operation="save", saved_at=now)
                settings["payload_catalog"] = ns
                saved.update(store=ns, old_rev=store["revision"], backup=backup)

            server._update_settings(change)
            ns = saved["store"]
            detail = (f"old_rev={saved['old_rev']} new_rev={ns['revision']} "
                      f"entries={len(ns['current']['entries'])} sets={len(ns['current']['sets'])} result=ok")
            return JSONResponse(describe(ns, backup=saved["backup"])), detail

        return await handle_mutation(request, "save", run, "save")

    @router.get("/history")
    async def get_history(request: Request):
        if refused := unavailable():
            return refused

        def _load_history():
            store, kind, backup = inspect_state(server._load_settings())
            if kind is not None:
                return None, corrupt_response(kind, backup)
            items = [{k: it[k] for k in ("revision", "saved_at", "actor", "operation", "restored_from", "summary")}
                     for it in reversed(store["history"])]
            return JSONResponse({"revision": store["revision"], "max_history": catalog.MAX_HISTORY, "history": items}), None

        ok_resp, corrupt_resp = await asyncio.to_thread(_load_history)
        if corrupt_resp is not None:
            audit_reject(request, "history", "catalog_corrupt")
            return corrupt_resp
        return ok_resp

    @router.post("/restore")
    async def restore_catalog(request: Request):
        def run(body, actor):
            catalog._object(body, ("revision", "target_revision"))
            req_rev, target_rev = body["revision"], body["target_revision"]
            if type(req_rev) is not int or req_rev < 0 or type(target_rev) is not int or target_rev < 0:
                raise catalog.CatalogError("invalid_revision")
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            saved = {}

            def change(settings):
                store, kind, backup = inspect_state(settings)
                if kind is not None:
                    raise _CatalogConflict("catalog_corrupt")
                if req_rev != store["revision"]:
                    raise _CatalogConflict("revision_conflict", extra={"current_revision": store["revision"]})
                try:
                    ns, _ = catalog.restore_store(store, target_rev, expected_revision=req_rev,
                                                  actor=actor, saved_at=now)
                except catalog.CatalogError as exc:
                    if str(exc) == "history_not_found":
                        raise _CatalogConflict("history_not_found", status=404)
                    raise
                settings["payload_catalog"] = ns
                saved.update(store=ns, old_rev=store["revision"], backup=backup)

            server._update_settings(change)
            ns = saved["store"]
            detail = (f"old_rev={saved['old_rev']} new_rev={ns['revision']} restored_from={target_rev} "
                      f"entries={len(ns['current']['entries'])} sets={len(ns['current']['sets'])} result=ok")
            return JSONResponse(describe(ns, backup=saved["backup"])), detail

        return await handle_mutation(request, "restore", run, "restore")

    @router.post("/import")
    async def import_catalog(request: Request):
        def run(body, actor):
            catalog._object(
                body, ("format", "data"),
                ("mode", "check", "category", "confirm", "revision", "digest",
                 "source_digest", "schema_version", "recover"),
            )
            confirm = body.get("confirm", False)
            recover = body.get("recover", False)
            if type(confirm) is not bool or type(recover) is not bool:
                raise catalog.CatalogError("invalid_scalar")
            schema_ver = body.get("schema_version", 1)
            if type(schema_ver) is not int or schema_ver != 1:
                raise catalog.CatalogError("schema_version")

            if not confirm:
                store, kind, backup = inspect_state(server._load_settings())
                corrupt = kind is not None
                base = catalog.empty_store() if corrupt else store
                _, src_digest, _ = _project_builtin_sources()
                fmt, mode, prev, merged, errors = parse_import(body, base["current"])
                valid = not errors
                digest = catalog.import_confirm_digest(
                    merged, fmt=fmt, mode=mode, base_revision=base["revision"],
                    source_digest=src_digest, schema_version=1)
                return JSONResponse({
                    "valid": valid, "format": fmt, "mode": mode, "schema_version": 1,
                    "base_revision": base["revision"], "source_digest": src_digest,
                    "digest": digest, "catalog_digest": prev["digest"],
                    "count": prev["count"], "missing": prev["missing"],
                    "duplicates": prev["duplicates"], "blank": prev["blank"], "errors": errors,
                    "next_dropped_revisions": [] if corrupt else catalog.next_dropped_revisions(base),
                    "corrupt_recovery": corrupt, "overwrites_invalid_section": corrupt,
                    "backup_preserved": backup,
                    "diff_summary": {
                        "before_entries": len(base["current"]["entries"]),
                        "after_entries": len(merged["entries"]) if valid else len(base["current"]["entries"]),
                        "before_sets": len(base["current"]["sets"]),
                        "after_sets": len(merged["sets"]) if valid else len(base["current"]["sets"]),
                    },
                }), None

            if "schema_version" not in body:
                raise catalog.CatalogError("schema_version")
            req_rev, req_digest, req_src = body.get("revision"), body.get("digest"), body.get("source_digest")
            if type(req_rev) is not int or req_rev < 0:
                raise catalog.CatalogError("invalid_revision")
            if (type(req_digest) is not str or not catalog._DIGEST.fullmatch(req_digest)
                    or type(req_src) is not str or not catalog._DIGEST.fullmatch(req_src)):
                raise catalog.CatalogError("invalid_digest")
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            saved = {}

            def change(settings):
                store, kind, backup = inspect_state(settings)
                corrupt = kind is not None
                if corrupt and not recover:
                    raise _CatalogConflict("catalog_corrupt")
                base = catalog.empty_store() if corrupt else store
                if req_rev != base["revision"]:
                    raise _CatalogConflict("revision_conflict", extra={"current_revision": base["revision"]})
                _, cur_src, _ = _project_builtin_sources()
                if req_src != cur_src:
                    raise _CatalogConflict("preview_stale")
                fmt, mode, _, merged, errors = parse_import(body, base["current"])
                if errors:
                    raise _CatalogConflict("invalid_import", status=400, extra={"errors": errors})
                expected = catalog.import_confirm_digest(
                    merged, fmt=fmt, mode=mode, base_revision=base["revision"],
                    source_digest=cur_src, schema_version=1)
                if req_digest != expected:
                    raise _CatalogConflict("preview_mismatch")
                if corrupt:
                    ns = catalog.validate_store({"schema_version": 1, "revision": 1, "current": merged, "history": []})
                else:
                    ns, _ = catalog.commit_store(base, merged, expected_revision=req_rev,
                                                 actor=actor, operation="import", saved_at=now)
                settings["payload_catalog"] = ns
                saved.update(store=ns, old_rev=base["revision"], fmt=fmt, mode=mode, recovered=corrupt, backup=backup)

            server._update_settings(change)
            ns = saved["store"]
            detail = (f"old_rev={saved['old_rev']} new_rev={ns['revision']} "
                      f"entries={len(ns['current']['entries'])} sets={len(ns['current']['sets'])} "
                      f"format={saved['fmt']} mode={saved['mode']} recovered={saved['recovered']} result=ok")
            return JSONResponse(describe(ns, backup=saved["backup"])), detail

        return await handle_mutation(request, "import", run, "import")

    @router.get("/export")
    async def export_catalog(request: Request, format: str = "json"):
        if refused := unavailable():
            return refused
        if format not in _EXPORT_FORMATS:
            audit_reject(request, "export", "invalid_format")
            return err("invalid_format", 400)

        def _export():
            store, kind, backup = inspect_state(server._load_settings())
            if kind is not None:
                return None, corrupt_response(kind, backup)
            fn, media, ext, exact = _EXPORT_FORMATS[format]
            out = fn(store["current"])
            return Response(
                content=out["text"], media_type=media,
                headers={
                    "Content-Disposition": f'attachment; filename="payload-catalog.{ext}"',
                    "X-Catalog-Digest": out["digest"],
                    "X-Catalog-Missing": str(out["missing"]),
                    "X-Catalog-Exact-Roundtrip": exact,
                },
            ), None

        ok_resp, corrupt_resp = await asyncio.to_thread(_export)
        if corrupt_resp is not None:
            audit_reject(request, "export", "catalog_corrupt")
            return corrupt_resp
        return ok_resp

    return router
