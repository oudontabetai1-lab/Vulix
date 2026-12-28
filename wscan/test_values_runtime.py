"""検査単位の正常値状態。秘密の実値は保存せず、送信時だけ解決する。"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
from urllib.parse import urlsplit

from wscan import output_masks, url_scope
from wscan.test_values import (
    Resolver, SecretValue, ValueContext, ValueErrorConfig, legacy_value, parse_overrides,
    secret_field, select_config,
)


def _verifier(value, salt):
    return hashlib.scrypt(value.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()


class ChoiceStateChanged(ValueErrorConfig):
    """選択肢を同定できず、送信前のメタデータ取り直しが必要。"""


def _choice_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


_ENV_NAME_RE = re.compile(r"WSCAN_TV_[A-Za-z0-9_]+")


def has_configured_test_values(config=None, *, profile: str = "", overrides=None) -> bool:
    """設定または今回の指定に空でない正常値設定・上書きが含まれるか（純粋関数）。"""
    if str(profile or "").strip():
        return True
    if overrides:
        if isinstance(overrides, dict):
            if any(str(k).strip() for k in overrides):
                return True
        elif isinstance(overrides, (list, tuple, set)):
            if any(str(item).strip() for item in overrides):
                return True
        else:
            return True
    if isinstance(config, dict):
        if config.get("defaults") or config.get("rules") or str(config.get("active_profile") or "").strip():
            return True
    return False


def _scan_env_names_defensive(config: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(config, dict):
        return names

    def _collect_rules(rules: Any) -> None:
        if not isinstance(rules, list):
            return
        for rule in rules:
            if not isinstance(rule, dict) or rule.get("enabled") is False:
                continue
            val = rule.get("value")
            if isinstance(val, dict) and val.get("generator") == "env":
                name = val.get("name")
                if isinstance(name, str) and _ENV_NAME_RE.fullmatch(name):
                    names.add(name)

    _collect_rules(config.get("rules"))
    profiles = config.get("profiles")
    if isinstance(profiles, list):
        for prof in profiles:
            if isinstance(prof, dict):
                _collect_rules(prof.get("rules"))
    return names


def collect_env_secret_values(
    config=None,
    *,
    profile: str = "",
    snapshot=None,
    environ=None,
) -> tuple[str, ...]:
    """設定・プロファイル・既存スナップショットから env 由来の秘密値を読み取り専用で集める。

    ファイル書き込みや ValueRuntime の新規採用は一切行わず、例外も送出しない。
    """
    env = os.environ if environ is None else environ
    names: set[str] = set()

    if isinstance(snapshot, dict):
        snap_env = snapshot.get("env")
        if isinstance(snap_env, dict):
            for key in snap_env:
                if isinstance(key, str) and _ENV_NAME_RE.fullmatch(key):
                    names.add(key)
        names.update(_scan_env_names_defensive(snapshot.get("config")))

    if config is not None:
        try:
            selected = select_config(request=config, profile=profile)
            active = next(
                (p for p in selected.get("profiles", []) if p.get("id") == selected.get("active_profile")),
                {},
            )
            for rule in [*active.get("rules", []), *selected.get("rules", [])]:
                if rule.get("enabled", True) and rule.get("value", {}).get("generator") == "env":
                    name = rule["value"].get("name", "")
                    if isinstance(name, str) and _ENV_NAME_RE.fullmatch(name):
                        names.add(name)
        except ValueErrorConfig:
            names.update(_scan_env_names_defensive(config))
        except Exception:
            names.update(_scan_env_names_defensive(config))

    values: list[str] = []
    for name in sorted(names):
        raw = env.get(name)
        if isinstance(raw, str) and 4 <= len(raw) <= 4096:
            values.append(raw)
    return tuple(dict.fromkeys(values))


class ValueRuntime:
    def __init__(self, config=None, *, profile="", overrides=None, snapshot=None,
                 legacy_resume=False, environ=None, persist=None, note=None):
        self.persist = persist
        self.note = note or (lambda reason: None)
        self.recording = False
        self.resumed = snapshot is not None or legacy_resume
        self.state = deepcopy(snapshot) if snapshot is not None else {
            "version": 1, "seed": secrets.token_hex(32), "salt": secrets.token_hex(16),
            "started_at": datetime.now(timezone.utc).isoformat(), "numbers": {},
            "selected": {}, "originals": {}, "env": {}, "choices": {},
            "config": select_config(request={} if legacy_resume else config, profile="" if legacy_resume else profile),
            "overrides": {} if legacy_resume else parse_overrides(overrides),
        }
        required = {"version", "seed", "salt", "started_at", "numbers", "selected", "originals", "env", "config", "overrides"}
        if (not isinstance(self.state, dict) or set(self.state) - {"choices"} != required
                or self.state["version"] != 1):
            raise ValueErrorConfig("正常値の再開情報が壊れています。")
        if any(not isinstance(self.state[k], dict) for k in ("numbers", "selected", "originals", "env")):
            raise ValueErrorConfig("正常値の再開情報が壊れています。")
        if len(self.state["numbers"]) > 10000 or len(self.state["originals"]) > 10000:
            raise ValueErrorConfig("正常値の再開情報が上限を超えています。")
        if "choices" not in self.state:
            self.state["choices"] = {}
        choices = self.state["choices"]
        if self.resumed and not choices:
            self.note("test_value_choice_legacy_current_state")
        if not isinstance(choices, dict) or len(choices) > 10000:
            raise ValueErrorConfig("選択状態の再開情報が壊れています。")
        total = 0
        for form_key, groups in choices.items():
            if not re.fullmatch(r"[0-9a-f]{64}", form_key) or not isinstance(groups, dict):
                raise ValueErrorConfig("選択状態の再開情報が壊れています。")
            for key, record in groups.items():
                if (not re.fullmatch(r"[0-9a-f]{64}", key) or not isinstance(record, dict)
                        or set(record) != {"members", "ambiguous", "form"} or type(record["ambiguous"]) is not bool
                        or not isinstance(record["form"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["form"])
                        or not isinstance(record["members"], dict)
                        or any(not re.fullmatch(r"[0-9a-f]{64}", member) or type(checked) is not bool
                               for member, checked in record["members"].items())):
                    raise ValueErrorConfig("選択状態の再開情報が壊れています。")
                total += len(record["members"])
        if total > 10000:
            raise ValueErrorConfig("選択状態の再開情報が上限を超えています。")
        try:
            if len(bytes.fromhex(self.state["seed"])) != 32 or len(bytes.fromhex(self.state["salt"])) != 16:
                raise ValueError
            datetime.fromisoformat(self.state["started_at"])
        except (ValueError, TypeError):
            raise ValueErrorConfig("正常値の再開情報が壊れています。") from None
        self.resolver = Resolver(self.state["config"], self.state, overrides=self.state["overrides"])
        env = os.environ if environ is None else environ
        names = {r["value"]["name"] for _, r in self.resolver.rules()
                 if r.get("enabled", True) and r["value"]["generator"] == "env"}
        resolved = {}
        for name in names:
            value = env.get(name)
            if not isinstance(value, str) or len(value) < 4 or len(value) > 4096:
                raise ValueErrorConfig("正常値の環境変数が未設定または長さの制限に合いません。")
            try:
                hashed = _verifier(value, self.state["salt"])
            except (ValueError, UnicodeError):
                raise ValueErrorConfig("正常値の環境変数を使用できません。") from None
            if snapshot is not None and not hmac.compare_digest(self.state["env"].get(name, ""), hashed):
                raise ValueErrorConfig("正常値の環境変数が前回と異なるため再開できません。")
            self.state["env"][name] = hashed
            resolved[name] = SecretValue(value)
        self.resolver.secrets = resolved

    def register_secrets(self):
        values = [v.reveal() for v in self.resolver.secrets.values()]
        if values:
            output_masks.add_values(values)
        url_scope.register_secret_values(("test_value", value) for value in values)

    def save(self):
        if self.persist is not None and self.persist() is not True:
            raise ValueErrorConfig("正常値を送信前に保存できませんでした。")

    def snapshot(self):
        # 伏せられた元値を再送の候補へ戻さない。
        result = deepcopy(self.state)
        result["originals"] = {k: v for k, v in result["originals"].items()
                               if output_masks.mask(v) == v and not output_masks.is_unresolved(v)
                               and url_scope.redact_secret_values(v) == v}
        return result

    def context(self, url, meta, control, *, purpose="baseline", flavor="single"):
        from wscan.injection_point import InjectionPoint
        name = control.get("name") or control.get("id") or ""
        typ = control.get("type", "text")
        protected = (typ in {"hidden", "password", "file"} or secret_field(name)
                     or name in meta.get("tokens", []))
        ip = InjectionPoint.for_form(url, name, form_index=meta.get("index", 0))
        action = urlsplit(meta.get("action", url))
        return ValueContext(url=url, field=name, method=meta.get("method", "GET").upper(), carrier="form",
                            type=typ, operation=meta.get("method", "GET").upper() + " " + action.path,
                            form_index=meta.get("index", 0), index=control.get("index", 0),
                            placeholder=control.get("placeholder", ""), protected=protected,
                            constraints=control.get("constraints", {}), purpose=purpose,
                            stable_parts=ip.stable_key_parts())

    def capture(self, url, meta, auth_user=""):
        if not self.recording or self.resumed:
            return
        self.register_secrets()
        form_key, groups = self._choice_groups(url, meta, auth_user)
        if form_key not in self.state["choices"]:
            records = {}
            for key, members in groups.items():
                if any(item[2] for item in members):
                    continue
                states = {identity: control["checked"] for control, identity, _ in members}
                records[key] = {"members": states, "ambiguous": len(states) != len(members),
                                "form": _choice_digest([meta.get("action", url), meta.get("method", "GET")])}
            count = sum(len(r["members"]) for g in self.state["choices"].values() for r in g.values())
            if count + sum(len(r["members"]) for r in records.values()) <= 10000 and len(self.state["choices"]) < 10000:
                self.state["choices"][form_key] = records
            else:
                self.note("test_value_choice_limit")
        for control in meta["controls"]:
            if control.get("type") in {"checkbox", "radio"}:
                continue
            ctx = self.context(url, meta, control)
            value = control["value"]
            if legacy_value(ctx, auth_user=auth_user)[0] == "auth":
                continue
            if ctx.protected or not value or not control["valid"] or not isinstance(value, str):
                continue
            if len(value) > 4096 or len(self.state["originals"]) >= 10000:
                continue
            if output_masks.mask(value) != value or url_scope.redact_secret_values(value) != value:
                continue
            self.state["originals"].setdefault(ctx.key(), value)

    def _choice_groups(self, url, meta, auth_user):
        from wscan.url_normalize import key_url
        form_key = _choice_digest([key_url(url), meta.get("index", 0)])
        groups = {}
        for control in meta["controls"]:
            if control.get("type") not in {"checkbox", "radio"}:
                continue
            ctx = self.context(url, meta, control)
            name = ctx.field
            key = _choice_digest([control["type"], name])
            identity = _choice_digest([name, control.get("id", ""), control["type"], control["value"], control.get("disabled", False)])
            value = control["value"]
            protected = (ctx.protected or legacy_value(ctx, auth_user=auth_user)[0] == "auth"
                         or not name or len(value) > 4096 or output_masks.mask(value) != value
                         or output_masks.is_unresolved(value) or url_scope.redact_secret_values(value) != value)
            groups.setdefault(key, []).append((control, identity, protected))
        return form_key, groups

    def _choice_values(self, url, meta, auth_user, targets):
        form_key, groups = self._choice_groups(url, meta, auth_user)
        saved = self.state["choices"].get(form_key, {})
        checked = {}
        excluded = set(targets)
        for control in meta["controls"]:
            ctx = self.context(url, meta, control)
            if ctx.protected or legacy_value(ctx, auth_user=auth_user)[0] == "auth":
                excluded.add(ctx.field)
        excluded_keys = {_choice_digest([typ, name]) for typ in ("checkbox", "radio") for name in excluded}
        for key, record in saved.items():
            if key in excluded_keys:
                continue
            members = groups.get(key, [])
            if any(protected or (control.get("name") or control.get("id")) in targets
                   for control, _, protected in members):
                continue
            identities = [identity for _, identity, _ in members]
            if (record["ambiguous"] or len(set(identities)) != len(identities)
                    or set(identities) != set(record["members"])
                    or record["form"] != _choice_digest([meta.get("action", url), meta.get("method", "GET")])):
                raise ChoiceStateChanged("test_value_choice_members_changed")
            for control, identity, _ in members:
                checked[control["index"]] = record["members"][identity]
        return checked

    def form_values(self, url, meta, *, auth_user="", auth_pass="", flavor="single", safe_values=None, targets=()):
        self.register_secrets()
        checked = self._choice_values(url, meta, auth_user, targets)
        plans = []
        for control in meta["controls"]:
            if control.get("type") in {"checkbox", "radio"}:
                plan = {"value": control["value"], "builtin": control["value"], "keep": True,
                        "configured": False, "rule_id": ""}
                if control["index"] in checked:
                    plan["checked"] = checked[control["index"]]
                plans.append(plan)
                continue
            ctx = self.context(url, meta, control)
            if auth_user and re.search("user|email|login|account|mail", (ctx.field + " " + ctx.placeholder).lower()):
                from dataclasses import replace
                ctx = replace(ctx, protected=True)
            kind, builtin = legacy_value(ctx, auth_user, auth_pass, flavor, safe_values)
            if kind == "auth":
                from dataclasses import replace
                ctx = replace(ctx, protected=True)
            original = self.state["originals"].get(ctx.key())
            if control["tag"] == "SELECT":
                builtin = next((o for o in control.get("options", []) if o != ""), control["value"])
            result = self.resolver.resolve(ctx, builtin, kind)
            keep = (not ctx.protected and not result["overwrite"] and original is not None
                    and original != "" and control["valid"] and control["value"] == original)
            if keep:
                result.update(value=original, source="original")
            if ctx.protected and kind not in {"auth", "hint.password"}:
                keep = True
                result.update(value=control["value"], source="protected")
            if result.get("reason", "").startswith("test_value"):
                self.note(result["reason"])
            if result["rule_id"]:
                self.state["selected"][ctx.key()] = result["rule_id"]
            plans.append({"value": result["value"], "builtin": builtin, "keep": keep,
                          "configured": result["source"] not in {"builtin", "original"},
                          "rule_id": result["rule_id"]})
        self.save()
        return plans

    def resolve_api(self, ctx, builtin, kind="api.string", original=False):
        self.register_secrets()
        result = self.resolver.resolve(ctx, builtin, kind)
        if original and not result["overwrite"]:
            return builtin
        if result["rule_id"]:
            self.state["selected"][ctx.key()] = result["rule_id"]
        if result.get("reason"):
            self.note(result["reason"])
        self.save()
        return result["value"]

    def spec_value(self, *, name, schema, builtin, url, method, carrier, operation=None, pointer="", original=False):
        from wscan.injection_point import InjectionPoint
        from wscan.test_values import legacy_value
        if carrier == "json":
            ip = InjectionPoint.for_json_body(method, url, pointer)
        elif carrier == "query":
            ip = InjectionPoint.for_url_param(url, name)
        else:
            ip = None
        inferred = ("boolean" if type(builtin) is bool else "integer" if type(builtin) is int else
                    "number" if type(builtin) is float else "string" if isinstance(builtin, str) else
                    "array" if isinstance(builtin, list) else "object" if isinstance(builtin, dict) else "null")
        json_type = schema.get("type") or inferred
        ctx = ValueContext(url=url, field=name, method=method, carrier=carrier,
                           json_type=json_type, operation=operation, pointer=pointer, purpose="crawl",
                           protected=secret_field(name), constraints={"min": schema.get("minimum"), "max": schema.get("maximum")},
                           stable_parts=ip.stable_key_parts() if ip is not None else ())
        kind, _ = legacy_value(ctx, flavor="api")
        return self.resolve_api(ctx, builtin, kind, original)

    def json_body(self, body, ip):
        from wscan.injection_point import InjectionPoint
        def visit(value, pointer):
            if isinstance(value, dict):
                return {k: visit(v, pointer + "/" + k.replace("~", "~0").replace("/", "~1")) for k, v in value.items()}
            if isinstance(value, list):
                return [visit(v, pointer + "/" + str(i)) for i, v in enumerate(value)]
            if pointer == ip.parameter_id:
                return value
            name = pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
            leaf = InjectionPoint.for_json_body(ip.method, ip.url, pointer)
            kind = "boolean" if type(value) is bool else "integer" if type(value) is int else "number" if type(value) is float else "string" if isinstance(value, str) else "null"
            ctx = ValueContext(url=ip.url, field=name, method=ip.method, carrier="json", pointer=pointer,
                               json_type=kind, operation=ip.operation_id or None, protected=secret_field(name),
                               stable_parts=leaf.stable_key_parts())
            return self.resolve_api(ctx, value, "api." + ("number" if kind == "integer" else kind), original=True)
        return visit(body, "")
