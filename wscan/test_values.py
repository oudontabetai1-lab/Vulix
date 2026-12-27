"""正常入力値の検証・解決。環境やファイルは呼出元から渡し、通信しない。"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import math
import re
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit
import uuid

from wscan.url_scope import is_sensitive_query_key


TYPE_VALUES = {
    "email": "tester@example.com", "url": "https://example.com", "tel": "090-0000-0000",
    "color": "#000000", "date": "2000-01-01", "datetime-local": "2000-01-01T00:00",
    "time": "12:00", "month": "2000-01", "week": "2000-W01", "number": "1", "range": "1",
}
HINT_VALUES = {
    "email": "tester@example.com", "url": "https://example.com", "phone": "090-0000-0000",
    "postal": "100-0001", "number": "1", "date": "2000-01-01", "address": "1-1 Test Street",
    "city": "Tokyo", "country": "Japan", "message": "test message", "password": "Test1234!",
    "first_name": "Taro", "last_name": "Yamada", "name": "TaroYamada", "title": "Test Title",
}
BUILTINS = {**{f"type.{k}": v for k, v in TYPE_VALUES.items()},
            **{f"hint.{k}": v for k, v in HINT_VALUES.items()}, "fallback": "test",
            "mail.email": "tester@example.com", "mail.fallback": "test",
            "api.number": 1, "api.boolean": True, "api.array": ["test"], "api.object": {},
            "api.string": "test"}
READONLY = {
    "control.xss": "wscanxssbaseline", "control.nosql": "baseline_value_wscan",
    "control.nosql_2": "baseline_value_wscan_2", "privesc.email": "wscan-action@example.test",
    "privesc.name": "wscan-action", "privesc.number": "1", "privesc.fallback": "wscan-action-probe",
    "registration.username": "wscan_<random>", "registration.password": "Wscan@<random>1!",
    "registration.email": "wscan_<random>@example-test.invalid",
    **{f"control.xss.{k}": v for k, v in {
        **TYPE_VALUES, "email": "wscanbaseline@example.com", "url": "https://wscanbaseline.example/x",
        "tel": "0000000000"}.items()},
}
_HINTS = [
    ("email", "email|mail"), ("url", "url|link|href|website|site"),
    ("phone", "phone|tel|mobile|fax|cell"), ("postal", "zip|postal|post.code|postcode"),
    ("number", "age|year|num|qty|quantity|amount|price|cost|score|count|total|size|limit|page"),
    ("date", "date"), ("address", "address|addr"), ("city", "city|town|prefecture|state|region"),
    ("country", "country"), ("message", "comment|message|description|body|content|text|memo|note"),
    ("password", "pass|password|passwd|pwd"), ("first_name", "first.?name|given.?name"),
    ("last_name", "last.?name|family.?name|surname"), ("name", "name"), ("title", "title|subject"),
]
_MULTI_HINTS = [(key, pattern) for key, pattern in _HINTS
                if key not in {"address", "city", "country", "first_name", "last_name"}]
_MULTI_HINTS = [(k, {"url": "url|link|href|website", "phone": "phone|tel|mobile|fax",
                    "postal": "zip|postal|postcode", "number": "age|year|num|qty|quantity|amount|price|count|score",
                    "message": "comment|message|description|body|content|text"}.get(k, p))
                for k, p in _MULTI_HINTS]
_MODES = {"exact", "partial", "regex"}
_CARRIERS = {"form", "query", "json", "path"}
_GENERATORS = {"fixed", "sequence", "uuid", "random", "datetime", "boundary_min", "boundary_max", "env"}


class ValueErrorConfig(ValueError):
    """値そのものを引用しない、利用者へ返せる検証エラー。"""


class SecretValue(str):
    """標準の JSON/str/repr は伏字。送信の境界だけ reveal を使う。"""
    def __new__(cls, value: str):
        obj = super().__new__(cls, "[REDACTED]")
        obj._secret = value
        return obj

    def reveal(self) -> str:
        return self._secret


def reveal(value):
    if isinstance(value, SecretValue):
        return value.reveal()
    if isinstance(value, dict):
        return {k: reveal(v) for k, v in value.items()}
    if isinstance(value, list):
        return [reveal(v) for v in value]
    return value


def secret_field(name: str) -> bool:
    from wscan.token_lifecycle import is_token_field_name
    return (is_sensitive_query_key(name) or is_token_field_name(name)
            or bool(re.search("pass|password|passwd|pwd", name.lower())))


def safe_regex(pattern: str) -> re.Pattern:
    if not isinstance(pattern, str) or len(pattern) > 200:
        raise ValueErrorConfig("正規表現は 200 文字までです。")
    # 非捕捉グループも含め、構文木で消える前にグループと量指定の結合を数える。
    depth = groups = 0
    group_stack = [0]
    branch_counts = {}
    in_class = escaped = False
    previous_group = False
    for i, char in enumerate(pattern):
        if escaped:
            escaped = False
            previous_group = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "[":
            in_class = True
        if in_class:
            if char == "]":
                in_class = False
            continue
        if char == "(":
            depth += 1
            groups += 1
            group_stack.append(groups)
            if depth > 1 or groups > 2 or (pattern[i:i+2] == "(?" and pattern[i:i+3] != "(?:"):
                raise ValueErrorConfig("正規表現のグループは入れ子なしで 2 個までです。")
        if previous_group and char in "*+?{":
            raise ValueErrorConfig("グループの繰り返しは使えません。")
        previous_group = char == ")"
        if char == ")":
            depth -= 1
            if len(group_stack) > 1:
                group_stack.pop()
        if char == "|":
            group_id = group_stack[-1]
            branch_counts[group_id] = branch_counts.get(group_id, 1) + 1
    if sum(branch_counts.values()) > 20:
        raise ValueErrorConfig("正規表現の選択肢は合計 20 個までです。")
    try:
        tree = re._parser.parse(pattern, 0)
        compiled = re.compile(pattern)
    except (re.error, OverflowError, RecursionError):
        raise ValueErrorConfig("正規表現の構文が正しくありません。") from None
    repeats = alternatives = 0

    def visit(nodes):
        nonlocal repeats, alternatives
        for op, arg in nodes:
            name = str(op)
            if name == "MAX_REPEAT":
                repeats += 1
                if len(arg[2]) != 1 or str(arg[2][0][0]) not in {"LITERAL", "NOT_LITERAL", "IN", "ANY", "CATEGORY"}:
                    raise ValueErrorConfig("繰り返せるのは 1 文字か文字クラスだけです。")
                visit(arg[2])
            elif name == "SUBPATTERN":
                if arg[1] or arg[2]:
                    raise ValueErrorConfig("正規表現のフラグは埋め込めません。")
                visit(arg[3])
            elif name == "BRANCH":
                alternatives += len(arg[1])
                for branch in arg[1]:
                    visit(branch)
            elif name == "IN":
                if any(str(o) not in {"LITERAL", "RANGE", "CATEGORY", "NEGATE"} for o, _ in arg):
                    raise ValueErrorConfig("文字クラスが対応していない形です。")
            elif name not in {"LITERAL", "NOT_LITERAL", "ANY", "AT", "CATEGORY"}:
                raise ValueErrorConfig("対応していない正規表現です。")
    visit(tree)
    if repeats > 2 or alternatives > 20 or tree.state.flags != re.UNICODE:
        raise ValueErrorConfig("正規表現は繰り返し 2 個・選択肢 20 個まで、フラグなしです。")
    return compiled


def _text(value, limit=4096):
    if not isinstance(value, str) or len(value) > limit:
        raise ValueErrorConfig("文字列の型または長さが正しくありません。")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueErrorConfig("文字列に不正な文字が含まれています。") from None
    return value


def _scalar(value):
    try:
        json.dumps(value, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        raise ValueErrorConfig("値の型または構造が正しくありません。") from None
    if isinstance(value, str):
        _text(value)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueErrorConfig("数値は有限値にしてください。")
    elif not isinstance(value, (int, float, bool, type(None))):
        if len(json.dumps(value, ensure_ascii=False)) > 4096:
            raise ValueErrorConfig("値は 4096 文字までです。")


def validate(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise ValueErrorConfig("test_values はオブジェクトで指定してください。")
    if len(json.dumps(raw, ensure_ascii=False).encode("utf-8")) > 1_000_000:
        raise ValueErrorConfig("設定は 1 MB までです。")
    if set(raw) - {"revision", "defaults", "active_profile", "rules", "profiles"}:
        raise ValueErrorConfig("対応していない設定項目があります。")
    revision = raw.get("revision", 0)
    if type(revision) is not int or revision < 0:
        raise ValueErrorConfig("revision は 0 以上の整数です。")
    result = {"revision": revision, "defaults": {}, "active_profile": raw.get("active_profile", ""),
              "rules": [], "profiles": []}
    _text(result["active_profile"], 128)
    count = 0

    def layer(obj):
        nonlocal count
        defaults = obj.get("defaults", {})
        rules = obj.get("rules", [])
        if not isinstance(defaults, dict) or not isinstance(rules, list):
            raise ValueErrorConfig("defaults と rules の型が正しくありません。")
        for key, value in defaults.items():
            if key not in BUILTINS or key == "hint.password":
                raise ValueErrorConfig("変更できない組み込み値です。")
            _scalar(value)
            if type(value) is not type(BUILTINS[key]):
                raise ValueErrorConfig("組み込み値と同じ型で指定してください。")
        ids = set()
        cleaned = []
        for rule in rules:
            count += 1
            if count > 500 or not isinstance(rule, dict):
                raise ValueErrorConfig("規則は全体で 500 個までです。")
            if set(rule) - {"id", "name", "enabled", "purpose", "match", "value", "overwrite"}:
                raise ValueErrorConfig("規則に対応していない項目があります。")
            rid = _text(rule.get("id"), 128)
            if not rid or rid in ids:
                raise ValueErrorConfig("規則 ID は空でなく、同じ層で一意にしてください。")
            ids.add(rid)
            _text(rule.get("name", ""), 128)
            if _text(rule.get("purpose", "baseline"), 128) not in {"baseline", "crawl"}:
                raise ValueErrorConfig("規則の用途が正しくありません。")
            for flag in ("enabled", "overwrite"):
                if flag in rule and type(rule[flag]) is not bool:
                    raise ValueErrorConfig("有効と上書きは真偽値です。")
            match = rule.get("match", {})
            value = rule.get("value", {})
            if not isinstance(match, dict) or set(match) - {"field", "url", "operation", "method", "carrier", "type", "json_type"}:
                raise ValueErrorConfig("規則の条件が正しくありません。")
            for key, item in match.items():
                if key in {"field", "url", "operation"}:
                    if (not isinstance(item, dict) or set(item) != {"mode", "value"}
                            or _text(item["mode"], 128) not in _MODES):
                        raise ValueErrorConfig("一致条件の型が正しくありません。")
                    _text(item["value"], 4096)
                    if item["mode"] == "regex":
                        safe_regex(item["value"])
                else:
                    _text(item, 128)
                    if key == "carrier" and item not in _CARRIERS:
                        raise ValueErrorConfig("対応していない入力経路です。")
            if not isinstance(value, dict) or _text(value.get("generator"), 128) not in _GENERATORS:
                raise ValueErrorConfig("値の生成方式が正しくありません。")
            generator = value["generator"]
            allowed = {"generator", "value"} if generator == "fixed" else {
                "generator", "name"} if generator == "env" else {"generator", "start", "step"} if generator == "sequence" else {
                "generator", "length", "alphabet"} if generator == "random" else {"generator", "offset_seconds", "format"} if generator == "datetime" else {"generator"}
            if set(value) - allowed:
                raise ValueErrorConfig("生成方式に対応していない項目があります。")
            if generator == "fixed":
                if "value" not in value:
                    raise ValueErrorConfig("固定値が必要です。")
                _scalar(value["value"])
                field_match = match.get("field", {})
                if secret_field(field_match.get("value", "")):
                    raise ValueErrorConfig("秘密らしい欄は env 参照を使ってください。")
            elif generator == "env":
                if not re.fullmatch(r"WSCAN_TV_[A-Za-z0-9_]+", _text(value.get("name", ""), 128)):
                    raise ValueErrorConfig("WSCAN_TV_ で始まる環境変数だけを使えます。")
            elif generator == "random":
                if type(value.get("length", 16)) is not int or not 1 <= value.get("length", 16) <= 4096:
                    raise ValueErrorConfig("ランダム値の長さは 1〜4096 です。")
                if not _text(value.get("alphabet", "abcdefghijklmnopqrstuvwxyz0123456789"), 256):
                    raise ValueErrorConfig("ランダム値の文字集合が空です。")
            elif generator == "sequence":
                if any(type(value.get(k, d)) is not int or abs(value.get(k, d)) > 10**12 for k, d in (("start", 1), ("step", 1))):
                    raise ValueErrorConfig("連番の開始と増分は範囲内の整数です。")
            elif generator == "datetime":
                if type(value.get("offset_seconds", 0)) is not int or abs(value.get("offset_seconds", 0)) > 315360000:
                    raise ValueErrorConfig("日時の差が範囲外です。")
                fmt = _text(value.get("format", "%Y-%m-%dT%H:%M:%S"), 128)
                if re.search(r"%(?![YymdHMSfz%])", fmt):
                    raise ValueErrorConfig("日時の書式は幅指定なしの年月日・時分秒・時差だけを使えます。")
            cleaned.append(deepcopy(rule))
        return deepcopy(defaults), cleaned
    result["defaults"], result["rules"] = layer(raw)
    profiles = raw.get("profiles", [])
    if not isinstance(profiles, list) or len(profiles) > 50:
        raise ValueErrorConfig("プロファイルは 50 個までです。")
    seen = set()
    for profile in profiles:
        if not isinstance(profile, dict) or set(profile) - {"id", "name", "defaults", "rules"}:
            raise ValueErrorConfig("プロファイルの型が正しくありません。")
        pid = _text(profile.get("id"), 128)
        name = _text(profile.get("name"), 128)
        if not pid or not name or pid in seen:
            raise ValueErrorConfig("プロファイル ID と名前を一意に指定してください。")
        seen.add(pid)
        defaults, rules = layer(profile)
        result["profiles"].append({"id": pid, "name": name, "defaults": defaults, "rules": rules})
    if result["active_profile"] and result["active_profile"] not in seen:
        raise ValueErrorConfig("選択したプロファイルがありません。")
    return result


@dataclass(frozen=True)
class ValueContext:
    url: str
    field: str
    method: str | None = None
    carrier: str | None = None
    type: str | None = None
    json_type: str | None = None
    operation: str | None = None
    pointer: str = ""
    form_index: int = 0
    index: int = 0
    placeholder: str = ""
    protected: bool = False
    purpose: str = "baseline"
    constraints: dict = field(default_factory=dict)
    stable_parts: tuple = ()

    def key(self) -> str:
        from wscan.checkpoint import unit_key
        from wscan.url_normalize import key_url
        url = key_url(self.url)
        base = self.stable_parts or (url, self.field, self.form_index,
                                    self.carrier or "", self.pointer)
        return unit_key(url, self.field, self.form_index, "test_value") + json.dumps(
            [list(base), self.method, self.carrier, self.pointer, self.index], ensure_ascii=False)


def legacy_value(ctx: ValueContext, auth_user="", auth_pass="", flavor="single", safe_values=None):
    typ = (ctx.type or "text").lower()
    hint = (ctx.field + " " + ctx.placeholder).lower()
    if flavor == "mail":
        key = "mail.email" if typ == "email" or "mail" in ctx.field.lower() else "mail.fallback"
        return key, BUILTINS[key]
    if flavor == "api":
        kind = ctx.json_type or "string"
        key = "api." + ({"integer": "number", "number": "number", "boolean": "boolean",
                          "array": "array", "object": "object"}.get(kind, "string"))
        return key, deepcopy(BUILTINS[key])
    if typ == "password":
        return "auth", auth_pass or "Test1234!"
    if auth_user and re.search("user|email|login|account|mail", hint):
        return "auth", auth_user
    if typ == "email" and "@" in auth_user:
        return "auth", auth_user
    if typ in {"number", "range"}:
        try:
            minimum = float(ctx.constraints.get("min", ""))
            value = str(math.ceil(minimum) or 1) if math.isfinite(minimum) and minimum >= 0 else "1"
        except (ValueError, TypeError):
            value = "1"
        return "type." + typ, value
    if typ in TYPE_VALUES:
        return "type." + typ, TYPE_VALUES[typ]
    for key, pattern in (_MULTI_HINTS if flavor == "multi" else _HINTS):
        if re.search(pattern, hint):
            if key == "name" and auth_user:
                return "auth", auth_user
            return "hint." + key, HINT_VALUES[key]
    return "fallback", (safe_values or {}).get(ctx.field) or "test"


class Resolver:
    """入力と保存状態だけで決まる解決処理。キャッシュも検査単位。"""
    def __init__(self, config, state, secrets: Mapping[str, SecretValue] | None = None, overrides=None):
        self.config = validate(config)
        self.state = state
        self.secrets = secrets or {}
        self.overrides = overrides or {}
        self.cache = {}
        self.patterns = {}

    def profile(self):
        return next((p for p in self.config["profiles"] if p["id"] == self.config["active_profile"]), {})

    def rules(self):
        return [("profile", r) for r in self.profile().get("rules", [])] + [("rule", r) for r in self.config["rules"]]

    def matches(self, rule, ctx):
        cache_key = (json.dumps(rule, sort_keys=True), ctx.key(), ctx.purpose,
                     ctx.type, ctx.json_type, ctx.operation)
        if cache_key in self.cache:
            return self.cache[cache_key]
        reason = ""
        matched = rule.get("enabled", True) and rule.get("purpose", "baseline") == ctx.purpose
        for key, condition in rule.get("match", {}).items():
            value = getattr(ctx, key)
            if value is None:
                matched, reason = False, "unknown:" + key
                break
            if key == "url":
                parts = urlsplit(value)
                value = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            if isinstance(condition, dict):
                mode, wanted = condition["mode"], condition["value"]
                if mode == "regex":
                    if len(value) > 100:
                        matched, reason = False, "regex_target_too_long:" + key
                        break
                    if wanted not in self.patterns:
                        self.patterns[wanted] = safe_regex(wanted)
                    ok = self.patterns[wanted].fullmatch(value) is not None
                else:
                    ok = value == wanted if mode == "exact" else wanted in value
            else:
                ok = value.upper() == condition.upper() if key == "method" else value == condition
            if not ok:
                matched = False
        if len(self.cache) >= 10000:
            self.cache.clear()
        self.cache[cache_key] = (bool(matched), reason)
        return bool(matched), reason

    def generate(self, spec, rid, ctx):
        kind = spec["generator"]
        digest = hmac.new(bytes.fromhex(self.state["seed"]),
                          (rid + "\0" + ctx.key()).encode(), hashlib.sha256).digest()
        if kind == "fixed":
            return deepcopy(spec["value"])
        if kind == "env":
            return self.secrets.get(spec["name"], SecretValue(""))
        if kind == "uuid":
            return str(uuid.UUID(bytes=digest[:16], version=4))
        if kind == "random":
            alphabet = spec.get("alphabet", "abcdefghijklmnopqrstuvwxyz0123456789")
            size = spec.get("length", 16)
            stream = hashlib.shake_256(digest).digest(size * 2)
            return "".join(alphabet[int.from_bytes(stream[i:i+2], "big") % len(alphabet)] for i in range(0, size * 2, 2))
        if kind == "sequence":
            key = rid + "\0" + ctx.key()
            numbers = self.state.setdefault("numbers", {})
            if key not in numbers:
                if len(numbers) >= 10000:
                    raise ValueErrorConfig("test_value_sequence_limit")
                numbers[key] = len(numbers)
            return spec.get("start", 1) + numbers[key] * spec.get("step", 1)
        if kind == "datetime":
            start = datetime.fromisoformat(self.state["started_at"])
            return (start + timedelta(seconds=spec.get("offset_seconds", 0))).strftime(spec.get("format", "%Y-%m-%dT%H:%M:%S"))
        boundary = ctx.constraints.get("min" if kind == "boundary_min" else "max")
        if boundary is None:
            raise ValueErrorConfig("test_value_boundary_unknown")
        return boundary

    def resolve(self, ctx: ValueContext, builtin, kind="fallback") -> dict:
        result = {"value": builtin, "source": "builtin", "rule_id": "", "matched": [], "ignored": [], "overwrite": False}
        if ctx.protected or ctx.type in {"password", "hidden", "file"}:
            result["reason"] = "protected"
            return result
        for source, rule in self.rules():
            matched, reason = self.matches(rule, ctx)
            if reason:
                result["ignored"].append({"id": rule["id"], "reason": reason})
            if matched:
                result["matched"].append(rule["id"])
                if not result["rule_id"]:
                    try:
                        value = self.generate(rule["value"], rule["id"], ctx)
                        _scalar(value)
                    except ValueErrorConfig as exc:
                        result["reason"] = str(exc)
                        continue
                    result.update(value=value, source=source, rule_id=rule["id"], overwrite=rule.get("overwrite", False))
        if not result["rule_id"]:
            for source, defaults in (("profile_default", self.profile().get("defaults", {})),
                                     ("user_default", self.config["defaults"])):
                if kind in defaults:
                    result.update(value=deepcopy(defaults[kind]), source=source)
                    break
        if ctx.field in self.overrides:
            result.update(value=self.overrides[ctx.field], source="override", overwrite=True, rule_id="")
        if secret_field(ctx.field) and result["source"] != "builtin" and not isinstance(result["value"], SecretValue):
            raise ValueErrorConfig("秘密らしい欄は env 参照を使ってください。")
        if ctx.json_type is not None:
            value = result["value"]
            correct = {"string": isinstance(value, str), "integer": type(value) is int,
                       "number": type(value) in (int, float), "boolean": type(value) is bool,
                       "object": isinstance(value, dict), "array": isinstance(value, list), "null": value is None}
            if not correct.get(ctx.json_type, False):
                result.update(value=builtin, source="builtin", reason="test_value_invalid_type")
        return result


def parse_overrides(items) -> dict:
    if items is None:
        return {}
    if isinstance(items, dict):
        result = deepcopy(items)
    elif isinstance(items, list):
        result = {}
        for item in items:
            if not isinstance(item, str) or "=" not in item:
                raise ValueErrorConfig("個別指定は NAME=VALUE です。")
            key, value = item.split("=", 1)
            result[_text(key, 128)] = _text(value)
    else:
        raise ValueErrorConfig("個別指定の型が正しくありません。")
    if len(result) > 500:
        raise ValueErrorConfig("個別指定は 500 個までです。")
    for key, value in result.items():
        _text(key, 128)
        _scalar(value)
        if secret_field(key):
            raise ValueErrorConfig("秘密らしい欄は env 規則を使ってください。")
    return result


def select_config(saved=None, yaml=None, request=None, profile="") -> dict:
    config = validate(request if request is not None else yaml if yaml is not None else saved or {})
    if profile:
        exact_id = [p["id"] for p in config["profiles"] if p["id"] == profile]
        candidates = exact_id if exact_id else [p["id"] for p in config["profiles"] if p["name"] == profile]
        if len(candidates) != 1:
            raise ValueErrorConfig("プロファイルがないか名前が重複しています。")
        config["active_profile"] = candidates[0]
    return config


def _builtin_purpose(key: str) -> str:
    if key.startswith("control."):
        return "Control"
    if key.startswith(("api.", "registration.", "privesc.")):
        return "Crawl"
    return "Baseline"


def describe(config) -> dict:
    cfg = validate(config)
    profile = next((p for p in cfg["profiles"] if p["id"] == cfg["active_profile"]), {})
    return {"config": cfg, "builtins": [
        {"id": key, "standard": value, "value": profile.get("defaults", {}).get(key, cfg["defaults"].get(key, value)),
         "changed": key in profile.get("defaults", {}) or key in cfg["defaults"],
         "editable": key != "hint.password", "purpose": _builtin_purpose(key),
         **({"reason": "秘密らしい欄のため既定値は変更できません（env 規則を使用してください）"} if key == "hint.password" else {})}
        for key, value in BUILTINS.items()] + [
        {"id": key, "standard": value, "value": value, "editable": False, "purpose": _builtin_purpose(key),
         "reason": "比較・認証・登録の判定に組み込まれた値"} for key, value in READONLY.items()]}
