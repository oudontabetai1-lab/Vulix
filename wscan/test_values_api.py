"""正常入力値の serve 専用 API。秘密の実値を読む入口は作らない。"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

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
