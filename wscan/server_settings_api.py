"""サーバー設定の保存 API（``/api/v1/settings/server``）。判定は ``wscan.server_settings``。"""
from __future__ import annotations

from contextlib import nullcontext
import os

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from wscan import server_settings as rules
from wscan.settings_schema import missing_confirmations
from wscan.url_scope import host_header_allowed, redact_config_url, ws_origin_allowed

LOCKOUT_KEY = "allowed_ws_origins_lockout"
_LOCKOUT = ("この保存の後は、今開いている画面を開き直すと接続できなくなります。別の接続先から開けるか、"
            "設定ファイルを直せることを確かめてから保存してください。")
_UNAVAILABLE = "サーバー設定は、serve で開いたダッシュボードでだけ使えます。"
_UNREADABLE = "保存値を読めないため使っていません。保存し直すか、保存値を削除してください。"
_LOST = ("設定ファイルが壊れていたため退避しました。保存した制限も失われています。内容を確認して保存し直し、"
         "不要なら退避ファイル（{}）を消してください。")


def _error(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def server_settings_router(server) -> APIRouter:
    router = APIRouter(prefix="/api/v1/settings/server")
    testing = False

    def not_serve() -> JSONResponse | None:
        # scan / agent のダッシュボードは設定ファイルの指定を持たず、保存値も検査へ効かない。
        return _error(_UNAVAILABLE, 409) if server.server_configured is None else None

    def describe() -> dict:
        stored = server.stored_server()
        saved = rules.load(stored)
        broken = rules.unreadable(stored)
        items = []
        for key, setting in rules.SETTINGS.items():
            state = rules.resolve(key, server.server_configured, os.environ, saved)
            item = {"key": key, "label": setting.label, "group": setting.group, "kind": setting.kind,
                    "help": setting.help, "effect": setting.effect,
                    "effect_label": rules.EFFECTS[setting.effect], "saved": key in saved or key in broken,
                    **({"unreadable": True} if key in broken else {})}
            if setting.kind == "secret":
                env = rules.env_value(key, os.environ) is not None
                item.update(source="env" if env else "saved" if key in saved else "default",
                            mode="readonly" if env else "free", set=env or key in saved)
            else:
                item.update(source=state["source"], mode=state["mode"], value=state["value"])
                if state["mode"] != "free":
                    item["fixed"] = state["base"]
                if key in saved:
                    item["saved_value"] = saved[key]
                if setting.kind == "url":  # 設定ファイルの URL は認証情報を含み得る
                    for name in ("value", "fixed", "saved_value"):
                        if name in item:
                            item[name] = redact_config_url(item[name])
            items.append(item)
        # 値は載せない。
        notices = [{"key": key, "reason": f"{rules.SETTINGS[key].label}: {_UNREADABLE}"}
                   for key in broken if key not in rules.RESTRICTIONS]
        if blocked := rules.block_reason(stored):
            notices.append({"key": "blocked", "reason": blocked})
        backup = server._settings_path().with_suffix(".json.corrupt")
        if backup.exists():
            notices.append({"key": "corrupt", "reason": _LOST.format(backup.name)})
        if reason := rules.nvd_key(server.server_configured, os.environ, saved)[1]:
            notices.append({"key": "nvd_api_key", "reason": reason})
        return {"settings": items, "notices": notices}

    def review(request: Request, before_saved: dict, after_saved: dict, confirm) -> tuple[list, list]:
        """保存の前後の実効値から、確認が済んでいない危険な変更と、知らせを返す。"""
        before = rules.values(server.server_configured, os.environ, before_saved)
        after = rules.values(server.server_configured, os.environ, after_saved)
        changed = {k: v for k, v in after.items() if v != before[k]}
        warnings = missing_confirmations(changed, before, confirm)
        if "allowed_ws_origins" in changed and LOCKOUT_KEY not in confirm:
            host, origin = request.headers.get("host"), request.headers.get("origin")

            def reachable(origins) -> bool:
                return ((origin is None or ws_origin_allowed(origin, host, request.url.scheme, origins))
                        and bool(server.auth_token
                                 or host_header_allowed([host or ""], origins, server.bind_host)))

            if reachable(before["allowed_ws_origins"]) and not reachable(after["allowed_ws_origins"]):
                warnings.append({"key": LOCKOUT_KEY, "reason": _LOCKOUT})
        reason = rules.nvd_key(server.server_configured, os.environ, after_saved)[1]
        return warnings, [{"key": "nvd_api_key", "reason": reason}] if reason else []

    def store(request: Request, saved: dict, action: str, keys) -> JSONResponse | None:
        try:
            server._update_settings(lambda settings: settings.__setitem__("server", saved))
        except Exception:
            return _error("保存に失敗しました。", 500)
        server.apply_server_settings()
        # 値は残さない。
        server._audit(action, server._client_ip(request), "keys=" + ",".join(sorted(keys)))
        return None

    @router.get("")
    async def get_settings():
        return not_serve() or JSONResponse(describe())

    @router.post("/test/{service}")
    async def test_intel(service: str, request: Request):
        nonlocal testing
        if refused := not_serve():
            return refused
        if service not in ("nvd", "osv", "eol"):
            return _error("接続テストの種類が不正です。")
        if testing:
            return JSONResponse({"result": "busy"}, status_code=409)
        testing = True
        try:
            from wscan import component_intel
            saved = rules.load(server.stored_server())
            configured = server.server_configured
            url_key = f"component_intel.{service}_base_url"
            # 通常の設定 API と同じ URL 検査と解決・キーの宛先束縛を使う。
            url = rules.parse(url_key, rules.resolve(url_key, configured, os.environ, saved)["value"])
            timeout = rules.resolve("component_intel.timeout", configured, os.environ, saved)["value"]
            key, reason = rules.nvd_key(configured, os.environ, saved) if service == "nvd" else ("", "")
            result = await component_intel.test_connection(service, base_url=url, timeout=min(timeout, 3.0), api_key=key)
            server._audit("server_intel_test", server._client_ip(request), f"service={service} result={result}")
            return JSONResponse({"result": result, "key_withheld": bool(reason)})
        except Exception:
            server._audit("server_intel_test", server._client_ip(request), f"service={service} result=unreachable")
            return JSONResponse({"result": "unreachable"})
        finally:
            testing = False

    @router.post("")
    async def save_settings(request: Request):
        if refused := not_serve():
            return refused
        try:
            body = await request.json()
        except Exception:
            return _error("Invalid JSON")
        if not isinstance(body, dict) or not isinstance(body.get("values"), dict):
            return _error("values をオブジェクトで指定してください。")
        confirm = body.get("confirm")
        confirm = [k for k in confirm if isinstance(k, str)] if isinstance(confirm, list) else []
        parsed = {}
        for key, raw in body["values"].items():
            if key not in rules.SETTINGS:
                return _error("保存できない設定が含まれています。")
            setting = rules.SETTINGS[key]
            if raw is None:
                return _error(f"{setting.label}: null は指定できません。保存値の削除は DELETE を使います。")
            try:
                value = rules.parse(key, raw)
            except ValueError as exc:
                return _error(str(exc))
            if setting.kind == "secret":
                if not value:
                    continue  # 空欄は変更なし
                if rules.env_value(key, os.environ) is not None:
                    return _error(f"{setting.label}: 環境変数で指定されているため変更できません。", 409)
            else:
                operator = rules.resolve(key, server.server_configured, os.environ, {})
                if rules.merge(setting.kind, operator["base"], operator["base_source"], value) is None:
                    origin = "環境変数" if operator["base_source"] == "env" else "設定ファイル"
                    return _error(f"{setting.label}: {origin}の指定があるため、緩める方向には保存できません。", 409)
            parsed[key] = value

        is_check = body.get("check") is True
        try:
            with nullcontext() if is_check else server._settings_guard():
                stored = server.stored_server()
                saved = rules.load(stored)
                # 他の項目の読めない値は残し、保存し直すか削除するまで検査を止めたままにする。
                new_stored = {**stored, **parsed}
                new_saved = rules.load(new_stored)
                url_key = "component_intel.nvd_base_url"
                url = rules.resolve(url_key, server.server_configured, os.environ, new_saved)["value"]
                if "nvd_api_key" in parsed:
                    new_stored["nvd_api_key_destination"] = new_saved["nvd_api_key_destination"] = url
                elif (url_key in parsed and saved.get("nvd_api_key")
                      and rules.env_value("nvd_api_key", os.environ) is None
                      and rules.origin_of(url) != rules.origin_of(saved.get("nvd_api_key_destination", ""))):
                    return _error("NVD の宛先が変わるため、API キーを入力し直してください。")

                warnings, notices = review(request, saved, new_saved, confirm)
                if is_check:
                    return JSONResponse({"warnings": warnings, "notices": notices})
                failed = store(request, new_stored, "server_settings_update", parsed)
                if failed is not None:
                    return failed
        except Exception:
            return _error("保存に失敗しました。", 500)
        return JSONResponse({"status": "ok", **({"warnings": warnings} if warnings else {}),
                             **({"notices": notices} if notices else {})})

    @router.delete("/{key}")
    async def delete_setting(key: str, request: Request):
        if refused := not_serve():
            return refused
        if key not in rules.SETTINGS:
            return _error("保存できない設定です。", 404)
        is_check = request.query_params.get("check") == "true"
        try:
            with nullcontext() if is_check else server._settings_guard():
                stored = server.stored_server()
                new_stored = {k: v for k, v in stored.items() if k != key and not (
                    key == "nvd_api_key" and k == "nvd_api_key_destination")}
                warnings, notices = review(request, rules.load(stored), rules.load(new_stored),
                                           request.query_params.getlist("confirm"))
                if is_check:
                    return JSONResponse({"warnings": warnings, "notices": notices})
                failed = store(request, new_stored, "server_settings_delete", [key])
                if failed is not None:
                    return failed
        except Exception:
            return _error("保存に失敗しました。", 500)
        return JSONResponse({"status": "ok", **({"warnings": warnings} if warnings else {}),
                             **({"notices": notices} if notices else {})})

    return router
