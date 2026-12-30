"""検査値の非実行カタログ。入出力はデータだけで、保存・送信は行わない。"""
from __future__ import annotations

import ast
import copy
import csv
import hashlib
import io
import json
import re

import yaml

from . import probe_contract
from .injection_point import InjectionPoint, parse_pointer
from .scanner_contract import Carrier, CapabilityState, ScannerContract, TransportKind, ValueKind


MAX_BYTES = 1_000_000
MAX_STORAGE_BYTES = 8_000_000
MAX_ENTRIES = 1000
MAX_ERRORS = 100
MAX_VALUE_BYTES = 4096
MAX_SETS = 100
MAX_REFS = 1000
MAX_HISTORY = 20
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 200
MAX_DEPTH = 16
OPERATIONS = frozenset({"save", "import", "restore"})
STANDARD_CHECKS = frozenset({"sqli", "xss", "os", "path_traversal"})
ENTRY_COLUMNS = ("id", "version", "enabled", "name", "check", "category", "tags",
                 "purpose", "contract_ref", "conditions", "source_ref", "literal", "secret_ref")
_JSON_COLUMNS = frozenset({"version", "enabled", "tags", "contract_ref", "conditions",
                           "source_ref", "literal", "secret_ref"})
_SYMBOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class CatalogError(ValueError):
    """値を含まない固定コードのみ。"""

    def __init__(self, code, *, line=1):
        super().__init__(code)
        self.line = line


def _fail(code):
    raise CatalogError(code)


def _text(value, limit=256):
    if type(value) is not str or len(value) > limit:
        _fail("invalid_text")
    try:
        value.encode("utf-8")
    except UnicodeError:
        _fail("invalid_encoding")
    return value


def _symbol(value):
    if not _SYMBOL.fullmatch(_text(value, 128)):
        _fail("invalid_id")
    return value


def _integer(value, minimum=1):
    if type(value) is not int or not minimum <= value <= 2147483647:
        _fail("invalid_integer")
    return value


def _object(value, required, optional=()):
    if type(value) is not dict:
        _fail("invalid_object")
    if set(value) - set(required) - set(optional):
        _fail("unknown_field")
    if set(required) - set(value):
        _fail("missing_field")


def _list(value, limit):
    if type(value) is not list or len(value) > limit:
        _fail("invalid_list")
    return value


def _tree(value, depth=0):
    if depth > MAX_DEPTH:
        _fail("depth_limit")
    if type(value) is dict:
        for key, child in value.items():
            _text(key, 256)
            _tree(child, depth + 1)
    elif type(value) is list:
        for child in value:
            _tree(child, depth + 1)
    elif type(value) is str:
        _text(value, MAX_BYTES)
    elif value is not None and type(value) not in (int, bool):
        _fail("invalid_scalar")


def _bytes(value):
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        _fail("invalid_scalar")


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("duplicate_key")
        result[key] = value
    return result


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_pairs,
                          parse_constant=lambda _: _fail("invalid_scalar"))
    except json.JSONDecodeError as exc:
        raise CatalogError("invalid_json", line=exc.lineno) from None
    except (ValueError, TypeError, RecursionError) as exc:
        if isinstance(exc, CatalogError):
            raise
        _fail("invalid_json")


def _source_ref(ref):
    _object(ref, ("source", "revision", "path", "key", "ordinal", "digest"))
    if type(ref["source"]) is not str or ref["source"] not in ("default", "community", "scanner"):
        _fail("invalid_source")
    _symbol(ref["revision"])
    path = _text(ref["path"], 256)
    if path.startswith(("/", "\\")) or "\\" in path or any(p in ("", ".", "..") for p in path.split("/")):
        _fail("invalid_source_path")
    _text(ref["key"], 256)
    _integer(ref["ordinal"], 0)
    if type(ref["digest"]) is not str or not _DIGEST.fullmatch(ref["digest"]):
        _fail("invalid_digest")


def _conditions(raw):
    _object(raw, (), ("carrier", "value_kind", "transport", "operation_id", "pointer"))
    for key, enum in (("carrier", Carrier), ("value_kind", ValueKind), ("transport", TransportKind)):
        if key in raw:
            if type(raw[key]) is not str:
                _fail("invalid_condition")
            try:
                enum(raw[key])
            except (ValueError, TypeError):
                _fail("invalid_condition")
    if "operation_id" in raw:
        _text(raw["operation_id"], 2048)
    if "pointer" in raw:
        pointer = _text(raw["pointer"], 2048)
        try:
            parse_pointer(pointer)
        except (ValueError, TypeError):
            _fail("invalid_pointer")


def _entry(entry):
    _object(entry, ("id", "version", "enabled", "name", "check", "category", "tags", "purpose", "conditions"),
            ("contract_ref", "source_ref", "literal", "secret_ref"))
    _symbol(entry["id"])
    _integer(entry["version"])
    if type(entry["enabled"]) is not bool:
        _fail("invalid_enabled")
    for key in ("name", "purpose"):
        _text(entry[key])
    for key in ("check", "category"):
        _symbol(entry[key])
    tags = _list(entry["tags"], 20)
    for tag in tags:
        _text(tag, 64)
    if len(set(tags)) != len(tags):
        _fail("duplicate_tag")
    _conditions(entry["conditions"])
    if entry.get("contract_ref") is not None:
        ref = entry["contract_ref"]
        _object(ref, ("contract_id", "version", "digest"))
        try:
            probe_contract.ContractRef(**ref)
        except probe_contract.ContractError:
            _fail("invalid_contract_ref")
    if sum(key in entry for key in ("source_ref", "literal", "secret_ref")) != 1:
        _fail("value_choice")
    if "literal" in entry:
        if len(_text(entry["literal"], MAX_VALUE_BYTES).encode("utf-8")) > MAX_VALUE_BYTES:
            _fail("value_limit")
    if "secret_ref" in entry:
        _symbol(entry["secret_ref"])
    if "source_ref" in entry:
        _source_ref(entry["source_ref"])
        if entry["source_ref"]["source"] in ("default", "community") and entry["source_ref"]["key"] != entry["check"]:
            _fail("source_check_mismatch")


def validate(raw):
    """全入口で使う current の検証。返り値は独立したコピー。"""
    _tree(raw)
    if len(_bytes(raw)) > MAX_BYTES:
        _fail("catalog_limit")
    _object(raw, ("schema_version", "entries", "sets", "active_selection"))
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        _fail("schema_version")
    entries = _list(raw["entries"], MAX_ENTRIES)
    by_ref = {}
    for entry in entries:
        _entry(entry)
        identity = (entry["id"], entry["version"])
        if identity in by_ref:
            _fail("duplicate_entry")
        by_ref[identity] = entry
    sets = {}
    for group in _list(raw["sets"], MAX_SETS):
        _object(group, ("id", "check", "mode", "refs"))
        _symbol(group["id"])
        _symbol(group["check"])
        if group["id"] in sets:
            _fail("duplicate_set")
        if group["mode"] not in ("append", "replace"):
            _fail("invalid_mode")
        seen = set()
        for ref in _list(group["refs"], MAX_REFS):
            _object(ref, ("entry_id", "version"))
            identity = (_symbol(ref["entry_id"]), _integer(ref["version"]))
            if identity in seen:
                _fail("duplicate_ref")
            seen.add(identity)
            if identity not in by_ref:
                _fail("missing_entry_ref")
            entry = by_ref[identity]
            if entry["check"] != group["check"]:
                _fail("check_mismatch")
            if group["check"] not in STANDARD_CHECKS or entry.get("source_ref", {}).get("source") == "scanner":
                _fail("unsupported_set_source")
        sets[group["id"]] = group
    selection = raw["active_selection"]
    if type(selection) is not dict:
        _fail("invalid_selection")
    for check, set_id in selection.items():
        _symbol(check)
        _symbol(set_id)
        if set_id not in sets or sets[set_id]["check"] != check:
            _fail("invalid_selection_ref")
    return copy.deepcopy(raw)


def empty_catalog():
    return {"schema_version": 1, "entries": [], "sets": [], "active_selection": {}}


def add_entry(catalog, entry):
    _tree(entry)
    result = validate(catalog)
    result["entries"].append(copy.deepcopy(entry))
    return validate(result)


def edit_entry(catalog, entry_id, changes):
    """新版を追加する。集合は明示的に変更するまで旧版を参照する。"""
    _tree(changes)
    result = validate(catalog)
    _object(changes, (), set(ENTRY_COLUMNS) - {"id", "version"})
    versions = [e for e in result["entries"] if e["id"] == entry_id]
    if not versions:
        _fail("entry_not_found")
    latest = max(versions, key=lambda e: e["version"])
    entry = copy.deepcopy(latest)
    if any(k in changes for k in ("source_ref", "literal", "secret_ref")):
        for key in ("source_ref", "literal", "secret_ref"):
            entry.pop(key, None)
    entry.update(copy.deepcopy(changes))
    entry["version"] = latest["version"] + 1
    result["entries"].append(entry)
    return validate(result)


def disable_entry(catalog, entry_id):
    return edit_entry(catalog, entry_id, {"enabled": False})


def copy_builtin(catalog, source_ref, *, entry_id, name, check, category):
    """本文を解決せず、利用者項目に参照を複製する。"""
    _tree(source_ref)
    return add_entry(catalog, {"id": entry_id, "version": 1, "enabled": True,
                              "name": name, "check": check, "category": category,
                              "tags": [], "purpose": "", "conditions": {},
                              "source_ref": copy.deepcopy(source_ref)})


def reorder_set(catalog, set_id, refs):
    _tree(refs)
    result = validate(catalog)
    group = next((g for g in result["sets"] if g["id"] == set_id), None)
    if group is None:
        _fail("set_not_found")
    _list(refs, MAX_REFS)
    if sorted(_bytes(r) for r in refs) != sorted(_bytes(r) for r in group["refs"]):
        _fail("order_membership_changed")
    group["refs"] = copy.deepcopy(refs)
    return validate(result)


def project_yaml(raw, *, source, path, revision):
    """呼出元が解決した YAML の参照一覧。本文は返さない。"""
    if source not in ("default", "community") or type(raw) is not bytes:
        _fail("invalid_source")
    if len(raw) > MAX_BYTES:
        _fail("source_limit")
    try:
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        _fail("invalid_source_yaml")
    if type(data) is not dict:
        _fail("invalid_source_yaml")
    records = []
    digest = _digest(raw)
    for key, values in data.items():
        if key == "llm_prompts":
            continue
        _symbol(key)
        known = type(values) is list and all(type(v) is str for v in values)
        ref = {"source": source, "revision": revision, "path": path, "key": key,
               "ordinal": 0, "digest": digest}
        _source_ref(ref)
        records.append({"source_ref": ref, "count": len(values) if known else None,
                        "supported": known and key in STANDARD_CHECKS,
                        "reason_code": "standard_candidate_source" if known and key in STANDARD_CHECKS
                        else "nonstandard_source" if known else "source_count_unknown",
                        "refs": [dict(ref, ordinal=i) for i in range(len(values))] if known else []})
    return records


def project_scanner_sources(sources, *, revision):
    """AST の固定集合だけを数える。動的・inline の残りは必ず件数不明。"""
    if type(sources) is not dict:
        _fail("invalid_source")
    records = []
    for path, raw in sources.items():
        if type(raw) is not bytes:
            _fail("invalid_source")
        if len(raw) > MAX_BYTES:
            _fail("source_limit")
        digest = _digest(raw)
        ref = {"source": "scanner", "revision": revision, "path": path,
               "key": "unclassified", "ordinal": 0, "digest": digest}
        _source_ref(ref)
        try:
            tree = ast.parse(raw)
        except (SyntaxError, ValueError, UnicodeError, RecursionError):
            _fail("invalid_source_python")
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                continue
            name = targets[0].id
            if not name.isupper() or not isinstance(node.value, (ast.List, ast.Tuple, ast.Dict, ast.Set)):
                continue
            if isinstance(node.value, (ast.List, ast.Tuple)):
                count = None if any(isinstance(e, ast.Starred) for e in node.value.elts) else len(node.value.elts)
            else:
                try:
                    count = len(ast.literal_eval(node.value))
                except (ValueError, TypeError, SyntaxError):
                    count = None
            named_ref = dict(ref, key=name)
            _source_ref(named_ref)
            records.append({"source_ref": named_ref, "count": count,
                            "line": node.lineno, "supported": False,
                            "reason_code": "scanner_specific_source"})
        records.append({"source_ref": ref, "count": None, "supported": False,
                        "reason_code": "dynamic_or_inline_count_unknown"})
    return records


def compatibility(entry, point, scanner, *, registry=None, evidence=None, source_available=None,
                  secret_available=None):
    """表示用の状態だけを返す。適用可も送信や確証の許可を意味しない。"""
    _tree(entry)
    _entry(entry)
    if (evidence is not None and type(evidence) is not probe_contract.ApplicabilityEvidence
            or registry is not None and type(registry) is not probe_contract.ContractRegistry
            or point is not None and type(point) is not InjectionPoint
            or scanner is not None and type(scanner) is not ScannerContract
            or type(point) is InjectionPoint and type(point.value_kind) is not ValueKind):
        _fail("invalid_compatibility_context")

    def result(status, reason):
        return {"status": status, "reason_code": reason}

    if not entry["enabled"]:
        return result("unavailable", "entry_disabled")
    availability = source_available if "source_ref" in entry else secret_available if "secret_ref" in entry else True
    if availability is False:
        return result("unavailable", "value_reference_unavailable")
    if entry["check"] not in STANDARD_CHECKS or entry.get("source_ref", {}).get("source") == "scanner":
        return result("unsupported", "nonstandard_source")
    if type(point) is not InjectionPoint or type(scanner) is not ScannerContract:
        return result("unknown", "input_context_missing")
    try:
        carrier = point.carrier
    except (ValueError, TypeError, KeyError):
        return result("unknown", "input_location_unknown")
    cap = scanner.capability(carrier)
    if cap is None or cap.state is not CapabilityState.SUPPORTED:
        return result("unsupported", "scanner_capability_unsupported")
    if point.value_kind is not ValueKind.UNKNOWN and point.value_kind not in cap.value_kinds:
        return result("inapplicable", "input_value_kind_incompatible")
    if evidence is not None and evidence.selected_transport not in cap.transports:
        return result("unsupported", "scanner_transport_unsupported")
    conditions = entry["conditions"]
    facts = {"carrier": carrier.value, "value_kind": point.value_kind.value,
             "operation_id": point.operation_id, "pointer": point.parameter_id}
    for key in ("carrier", "value_kind", "operation_id", "pointer"):
        if key in conditions and facts[key] != conditions[key]:
            return result("inapplicable", "condition_not_matched")
    if point.value_kind is ValueKind.UNKNOWN:
        return result("unknown", "input_value_kind_unknown")
    if "transport" in conditions:
        if evidence is None:
            return result("unknown", "transport_evidence_missing")
        if evidence.selected_transport.value != conditions["transport"]:
            return result("inapplicable", "condition_not_matched")
    if availability is not True:
        return result("unknown", "value_reference_availability_unknown")
    if entry.get("contract_ref") is None or registry is None:
        return result("unknown", "contract_reference_unknown")
    lookup = probe_contract.resolve_contract(probe_contract.ContractRef(**entry["contract_ref"]),
                                              registry, new_selection=True)
    if lookup.status != "resolved":
        return result(lookup.status, lookup.reason_code)
    if lookup.contract.check_type != entry["check"]:
        return result("inapplicable", "contract_check_mismatch")
    if evidence is None:
        return result("unknown", "applicability_evidence_missing")
    assessed = probe_contract.assess_applicability(
        lookup.contract, point, scanner, probe_contract.production_reference_snapshot(),
        evidence, new_selection=True)
    return result(assessed.status, assessed.reason_code)


def _resolve_source(ref, sources, loaded):
    """固定した出どころの値を返す。内容が変わっていれば最新へ読み替えず None。

    loaded は file ごとの (digest, 中身)。同じ file を参照の数だけ読み直さない。
    """
    key = (ref["source"], ref["path"])
    if key not in loaded:
        raw = sources.get(key)
        data = None
        if type(raw) is bytes:
            try:
                data = yaml.safe_load(raw)
            except (yaml.YAMLError, ValueError, RecursionError):  # ValueError は不正な日付など
                pass
        loaded[key] = (_digest(raw) if type(raw) is bytes else None, data)
    digest, data = loaded[key]
    if digest != ref["digest"]:
        return None
    try:
        values = data[ref["key"]]
        value = values[ref["ordinal"]] if type(values) is list else None
    except (LookupError, TypeError):
        return None
    return value if type(value) is str else None


def _storable(value):
    """写しに入れられる値か。出どころの値は利用者の直接入力と違い未検証。"""
    try:
        return len(_text(value, MAX_VALUE_BYTES).encode("utf-8")) <= MAX_VALUE_BYTES
    except CatalogError:
        return False


def freeze_selection(current, selection, *, revision, sources, builtin, is_secret):
    """開始時に 1 回作る写し。選択が空なら None（保存済みの active_selection は使わない）。

    sources は {(source, path): YAML の bytes}、builtin は {check: 内蔵の候補列}。
    """
    if not selection:
        return None
    valid = validate(current)
    _integer(revision, 0)
    validate({**valid, "active_selection": selection})
    by_ref = {(e["id"], e["version"]): e for e in valid["entries"]}
    latest = {}
    for entry in valid["entries"]:
        if entry["version"] >= latest.get(entry["id"], entry)["version"]:
            latest[entry["id"]] = entry
    groups = {g["id"]: g for g in valid["sets"]}
    frozen, loaded = {}, {}
    for check, set_id in selection.items():
        if check not in STANDARD_CHECKS:
            _fail("unsupported_set_source")
        items, omitted, seen = [], {}, set()
        for ref in groups[set_id]["refs"]:
            entry = by_ref[ref["entry_id"], ref["version"]]
            value = reason = None
            # 版を固定した集合は無効化の前の版を指し続けるので、最新版も確かめる。
            if not (entry["enabled"] and latest[entry["id"]]["enabled"]):
                reason = "disabled"
            elif "secret_ref" in entry:
                reason = "secret_ref"
            elif "transport" in entry["conditions"]:
                reason = "transport_condition"
            else:
                value = (entry["literal"] if "literal" in entry
                         else _resolve_source(entry["source_ref"], sources, loaded))
                if value is None:
                    reason = "source_unavailable"
                elif not _storable(value):
                    reason = "invalid_value"
                # 写しには項目の説明も残るので、値以外の文字列も確かめる。
                elif any(map(is_secret, (value, entry["name"], entry["purpose"], *entry["tags"],
                                         *entry["conditions"].values()))):
                    reason = "secret"
                elif value in seen:
                    reason = "duplicate"
            if reason:
                omitted[reason] = omitted.get(reason, 0) + 1
                continue
            seen.add(value)
            items.append({"entry": entry, "value": value, "builtin": value in builtin.get(check, ())})
        mode = groups[set_id]["mode"]
        if mode == "replace" and not items:
            _fail("no_sendable_value")
        frozen[check] = {"set_id": set_id, "mode": mode, "items": items, "omitted": omitted}
    snapshot = {"version": 1, "revision": revision, "sets": frozen}
    snapshot["digest"] = _digest(_bytes(snapshot))
    return validate_selection(snapshot)


def validate_selection(raw):
    """保存した写しの検証。壊れていれば空にせず理由つきで断る。返り値は独立したコピー。"""
    _tree(raw)
    if len(_bytes(raw)) > MAX_BYTES:
        _fail("snapshot_limit")
    _object(raw, ("version", "revision", "sets", "digest"))
    if type(raw["version"]) is not int or raw["version"] != 1:
        _fail("snapshot_version")
    if raw["digest"] != _digest(_bytes({k: v for k, v in raw.items() if k != "digest"})):
        _fail("snapshot_digest")
    _integer(raw["revision"], 0)
    if type(raw["sets"]) is not dict or not raw["sets"]:
        _fail("invalid_selection")
    for check, group in raw["sets"].items():
        if check not in STANDARD_CHECKS:
            _fail("unsupported_set_source")
        _object(group, ("set_id", "mode", "items", "omitted"))
        _symbol(group["set_id"])
        if group["mode"] not in ("append", "replace"):
            _fail("invalid_mode")
        for item in _list(group["items"], MAX_REFS):
            _object(item, ("entry", "value", "builtin"))
            _entry(item["entry"])
            if item["entry"]["check"] != check:
                _fail("check_mismatch")
            _text(item["value"], MAX_VALUE_BYTES)
            if type(item["builtin"]) is not bool:
                _fail("invalid_scalar")
        if group["mode"] == "replace" and not group["items"]:
            _fail("no_sendable_value")
        if type(group["omitted"]) is not dict:
            _fail("invalid_object")
        for count in group["omitted"].values():
            _integer(count)
    return copy.deepcopy(raw)


def merge_selection(candidates, group, *, point, contract, cap, unsent):
    """1 欄分の候補列と、足せなかった件数を返す。group は検証済みの写しの sets[check]。

    append は candidates の順を変えず後ろに足す。unsent は送信済みを除く関数で、
    足した後の列全体に掛ける（回収中でなければ恒等関数）。cap は 0 で無制限。
    """
    values = [] if group["mode"] == "replace" else list(candidates)
    seen, added, omitted = set(values), set(), {}

    def omit(reason, count=1):
        if count:
            omitted[reason] = omitted.get(reason, 0) + count

    for item in group["items"]:
        status = compatibility(item["entry"], point, contract, source_available=True)["status"]
        if status in ("unsupported", "inapplicable", "unavailable"):
            omit(status)
        elif item["value"] in seen:
            omit("duplicate")
        else:
            seen.add(item["value"])
            added.add(item["value"])
            values.append(item["value"])
    values = unsent(values)
    if cap > 0:
        omit("cap", sum(value in added for value in values[cap:]))
        values = values[:cap]
    return values, omitted


def provenance(snapshot, check, payload):
    """Finding に付ける未確証の印。写しに無い値と内蔵と同じ値は None。

    適用を確かめられる契約と証拠は検査側にまだ無いので、利用者の値は常に unknown。
    """
    group = snapshot["sets"].get(check, {}) if snapshot else {}
    for item in group.get("items", ()):
        if item["value"] == payload and not item["builtin"]:
            return {"compatibility": "unknown", "entry_id": item["entry"]["id"],
                    "version": item["entry"]["version"], "set_id": group["set_id"],
                    "revision": snapshot["revision"]}
    return None


def _input(raw):
    if type(raw) is bytes:
        if len(raw) > MAX_BYTES:
            _fail("import_limit")
        try:
            return raw.decode("utf-8-sig")
        except UnicodeError:
            _fail("invalid_encoding")
    if type(raw) is not str:
        _fail("invalid_text")
    if len(_text(raw, MAX_BYTES).encode("utf-8")) > MAX_BYTES:
        _fail("import_limit")
    return raw.removeprefix("\ufeff")


def _preview(catalog, *, errors=(), missing=0, duplicates=0, blank=0):
    errors = list(errors)
    values = [_bytes({key: entry[key] for key in ("source_ref", "literal", "secret_ref") if key in entry})
              for entry in catalog["entries"]]
    duplicates += len(values) - len(set(values))
    try:
        valid = validate(catalog)
    except CatalogError as exc:
        errors.append({"line": exc.line, "code": str(exc)})
        valid = empty_catalog()
    if errors:
        valid = empty_catalog()
    return {"catalog": valid, "count": len(catalog["entries"]), "missing": missing,
            "duplicates": duplicates, "blank": blank, "errors": list(errors),
            "digest": _digest(_bytes(valid)), "valid": not errors}


def import_json(raw):
    try:
        return _preview(validate(_json(_input(raw))))
    except CatalogError as exc:
        return _preview(empty_catalog(), errors=[{"line": exc.line, "code": str(exc)}],
                        duplicates=int(str(exc) in ("duplicate_entry", "duplicate_set", "duplicate_ref", "duplicate_key")),
                        missing=int(str(exc) in ("missing_field", "missing_entry_ref")))


def _safe_cell(cell):
    stripped = cell.lstrip()
    whitespace = cell[:len(cell) - len(stripped)]
    if any(c in "\t\r\n" for c in whitespace) or stripped.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
        return "'" + cell
    return cell


def export_json(catalog):
    valid = validate(catalog)
    return {"text": _bytes(valid).decode("utf-8"), "missing": 0,
            "digest": _digest(_bytes(valid))}


def export_csv(catalog):
    valid = validate(catalog)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(ENTRY_COLUMNS)
    for entry in valid["entries"]:
        cells = []
        for key in ENTRY_COLUMNS:
            if key not in entry:
                cell = ""
            elif key in _JSON_COLUMNS:
                cell = _bytes(entry[key]).decode("utf-8")
            else:
                cell = entry[key]
            cells.append(_safe_cell(cell))
        writer.writerow(cells)
    return {"text": stream.getvalue(), "missing": len(valid["sets"]) + len(valid["active_selection"]),
            "digest": _digest(_bytes(valid)), "exact_roundtrip": False}


def _csv_quotes(text):
    # csv.reader(strict=True) でも非引用 cell の途中の引用符は受理する。
    state = "start"
    line = 1
    for index, char in enumerate(text):
        if state == "quoted":
            if char == '"':
                state = "closed"
        elif state == "closed":
            if char == '"':
                state = "quoted"
            elif char in ",\r\n":
                state = "start"
            else:
                raise CatalogError("invalid_csv", line=line)
        elif char == '"':
            if state != "start":
                raise CatalogError("invalid_csv", line=line)
            state = "quoted"
        elif char in ",\r\n":
            state = "start"
        else:
            state = "plain"
        if char == "\n" or char == "\r" and (index + 1 == len(text) or text[index + 1] != "\n"):
            line += 1
    if state == "quoted":
        raise CatalogError("invalid_csv", line=line)


def import_csv(raw):
    catalog = empty_catalog()
    errors = []
    duplicates = 0
    missing = 0
    seen = set()
    reader = None
    try:
        text = _input(raw)
        _csv_quotes(text)
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = next(reader, [])
        if len(set(header)) != len(header):
            _fail("duplicate_column")
        if tuple(header) != ENTRY_COLUMNS:
            _fail("invalid_columns")
        while True:
            line = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                break
            if len(catalog["entries"]) >= MAX_ENTRIES or len(errors) >= MAX_ERRORS:
                _fail("entry_limit")
            try:
                if len(row) != len(header):
                    _fail("column_count")
                entry = {}
                for key, cell in zip(header, row):
                    if cell == "" and key in ("contract_ref", "source_ref", "literal", "secret_ref"):
                        continue
                    entry[key] = _json(cell) if key in _JSON_COLUMNS else cell
                _tree(entry)
                _entry(entry)
                identity = (entry["id"], entry["version"])
                if identity in seen:
                    duplicates += 1
                    _fail("duplicate_entry")
                seen.add(identity)
                catalog["entries"].append(entry)
            except CatalogError as exc:
                missing += int(len(row) < len(header) or str(exc) == "missing_field")
                errors.append({"line": line, "code": str(exc)})
    except (CatalogError, csv.Error) as exc:
        errors.append({"line": max(1, reader.line_num if reader else getattr(exc, "line", 1)),
                       "code": str(exc) if isinstance(exc, CatalogError) else "invalid_csv"})
    return _preview(catalog, errors=errors, duplicates=duplicates, missing=missing)


def import_text(raw, *, check, category):
    catalog = empty_catalog()
    errors = []
    blank = 0
    try:
        _symbol(check)
        _symbol(category)
        # splitlines() は Unicode の値内区切りまで分割するため使わない。
        text = _input(raw).replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        for line, value in enumerate(lines, 1):
            if value == "":
                blank += 1
                continue
            if len(catalog["entries"]) >= MAX_ENTRIES or len(errors) >= MAX_ERRORS:
                errors.append({"line": line, "code": "entry_limit"})
                break
            entry = {"id": f"draft-{line}", "version": 1, "enabled": False,
                     "name": f"Draft {line}", "check": check, "category": category,
                     "tags": [], "purpose": "", "conditions": {}, "literal": value}
            try:
                _entry(entry)
                catalog["entries"].append(entry)
            except CatalogError as exc:
                errors.append({"line": line, "code": str(exc)})
    except CatalogError as exc:
        errors.append({"line": 1, "code": str(exc)})
    return _preview(catalog, errors=errors, blank=blank)


def export_text(catalog):
    valid = validate(catalog)
    values = [e["literal"] for e in valid["entries"] if "literal" in e
              and e["literal"] != "" and not any(c in e["literal"] for c in "\r\n")]
    return {"text": "".join(v + "\n" for v in values),
            "missing": len(valid["entries"]) - len(values),
            "omitted_metadata": len(valid["entries"]),
            "omitted_sets": len(valid["sets"]) + len(valid["active_selection"]),
            "digest": _digest(_bytes(valid)), "exact_roundtrip": False}


def empty_store():
    return {"schema_version": 1, "revision": 0, "current": empty_catalog(), "history": []}


def _history_snapshot(item):
    _object(item, ("revision", "saved_at", "actor", "operation", "restored_from", "summary", "current"))
    _integer(item["revision"], 0)
    _text(item["saved_at"], 64)
    _text(item["actor"], 128)
    if type(item["operation"]) is not str or item["operation"] not in OPERATIONS:
        _fail("invalid_operation")
    if item["restored_from"] is not None:
        _integer(item["restored_from"], 0)
    _object(item["summary"], ("entries", "sets", "active_checks"))
    for key in ("entries", "sets", "active_checks"):
        _integer(item["summary"][key], 0)
    validate(item["current"])


def validate_store(raw):
    """保存用の payload_catalog 節（現在値と履歴）を検証する。上限 8 MB。"""
    _tree(raw)
    if len(_bytes(raw)) > MAX_STORAGE_BYTES:
        _fail("storage_limit")
    _object(raw, ("schema_version", "revision", "current", "history"))
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        _fail("schema_version")
    revision = _integer(raw["revision"], 0)
    validate(raw["current"])
    seen = set()
    for item in _list(raw["history"], MAX_HISTORY):
        _history_snapshot(item)
        if item["revision"] in seen:
            _fail("duplicate_history_revision")
        if item["revision"] >= revision:
            _fail("invalid_history_revision")
        seen.add(item["revision"])
    return copy.deepcopy(raw)


def next_dropped_revisions(store):
    valid = validate_store(store)
    return [valid["history"][0]["revision"]] if len(valid["history"]) >= MAX_HISTORY else []


def commit_store(store, next_current, *, expected_revision, actor, operation, saved_at, restored_from=None):
    """revision 一致を確認し、旧版を履歴へ積んで新版を返す。8 MB 超過は自動間引きせず拒否。"""
    if type(expected_revision) is not int or not 0 <= expected_revision <= 2147483647:
        _fail("invalid_revision")
    valid_store = validate_store(store)
    if expected_revision != valid_store["revision"]:
        _fail("revision_conflict")
    if type(operation) is not str or operation not in OPERATIONS:
        _fail("invalid_operation")
    _text(actor, 128)
    _text(saved_at, 64)
    if restored_from is not None:
        _integer(restored_from, 0)
    valid_next = validate(next_current)
    prev = valid_store["current"]
    snapshot = {
        "revision": valid_store["revision"], "saved_at": saved_at, "actor": actor,
        "operation": operation, "restored_from": restored_from,
        "summary": {"entries": len(prev["entries"]), "sets": len(prev["sets"]),
                    "active_checks": len(prev["active_selection"])},
        "current": prev,
    }
    history = list(valid_store["history"]) + [snapshot]
    dropped = [history.pop(0)["revision"] for _ in range(max(0, len(history) - MAX_HISTORY))]
    next_store = {"schema_version": 1, "revision": valid_store["revision"] + 1,
                  "current": valid_next, "history": history}
    return validate_store(next_store), dropped


def restore_store(store, target_revision, *, expected_revision, actor, saved_at):
    """履歴の過去版を再検証し、新しい revision として保存する。"""
    if type(target_revision) is not int or not 0 <= target_revision <= 2147483647:
        _fail("invalid_revision")
    valid_store = validate_store(store)
    target = next((item for item in valid_store["history"] if item["revision"] == target_revision), None)
    if target is None:
        _fail("history_not_found")
    return commit_store(
        valid_store, validate(target["current"]), expected_revision=expected_revision,
        actor=actor, operation="restore", saved_at=saved_at, restored_from=target_revision,
    )


def merge_import(base_current, imported_current, *, mode):
    if type(mode) is not str or mode not in ("replace", "append"):
        _fail("invalid_mode")
    imported = validate(imported_current)
    if mode == "replace":
        return imported
    merged = validate(base_current)
    merged["entries"].extend(imported["entries"])
    merged["sets"].extend(imported["sets"])
    for check, set_id in imported["active_selection"].items():
        merged["active_selection"].setdefault(check, set_id)
    return validate(merged)


def import_confirm_digest(catalog_data, *, fmt, mode, base_revision, source_digest, schema_version=1):
    """下見と確定の一致判定に使う連結 digest。"""
    if type(fmt) is not str or fmt not in ("json", "csv", "text"):
        _fail("invalid_format")
    if type(mode) is not str or mode not in ("replace", "append"):
        _fail("invalid_mode")
    _integer(base_revision, 0)
    if type(schema_version) is not int or schema_version != 1:
        _fail("schema_version")
    if type(source_digest) is not str or not _DIGEST.fullmatch(source_digest):
        _fail("invalid_digest")
    return _digest(_bytes({
        "schema_version": schema_version, "format": fmt, "mode": mode,
        "base_revision": base_revision, "source_digest": source_digest,
        "catalog_digest": _digest(_bytes(validate(catalog_data))),
    }))


def filter_entries(entries, *, query="", category="", tag="", purpose="", check="",
                   source="", compatibility_filter="", condition="", compat_by_ref=None,
                   offset=0, limit=DEFAULT_PAGE_SIZE):
    """項目一覧の検索・絞り込み・ページ分割。"""
    if type(offset) is not int or offset < 0:
        _fail("invalid_offset")
    if type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE:
        _fail("invalid_limit")
    q = _text(query, 256).strip().casefold()
    cat = _text(category, 128).strip().casefold()
    tg = _text(tag, 64).strip().casefold()
    purp = _text(purpose, 256).strip().casefold()
    chk = _text(check, 128).strip().casefold()
    src = _text(source, 32).strip().casefold()
    comp = _text(compatibility_filter, 32).strip().casefold()
    cond = _text(condition, 256).strip().casefold()
    compat_map = compat_by_ref or {}

    matched = []
    for item in entries:
        item_compat = compat_map.get(f"{item['id']}@{item['version']}") or {
            "status": "unknown", "reason_code": "input_context_missing",
        }
        if chk and item["check"].casefold() != chk:
            continue
        if cat and item["category"].casefold() != cat:
            continue
        if tg and not any(t.casefold() == tg for t in item["tags"]):
            continue
        if purp and purp not in item["purpose"].casefold():
            continue
        if src:
            item_src = ("literal" if "literal" in item else "secret_ref" if "secret_ref" in item
                        else item.get("source_ref", {}).get("source", ""))
            if item_src != src:
                continue
        if comp and item_compat.get("status", "").casefold() != comp:
            continue
        if cond and not any(cond in f"{k}={v}".casefold() for k, v in item["conditions"].items()):
            continue
        if q:
            hay = [item["id"], item["name"], item["check"], item["category"], item["purpose"],
                   *item["tags"], item.get("literal", ""), item.get("secret_ref", "")]
            if "source_ref" in item:
                hay.extend([item["source_ref"]["source"], item["source_ref"]["path"], item["source_ref"]["key"]])
            if not any(q in part.casefold() for part in hay if part):
                continue
        matched.append({"entry": item, "compatibility": item_compat})

    page = matched[offset:offset + limit]
    return {"items": page, "total": len(matched), "offset": offset, "limit": limit,
            "has_more": offset + limit < len(matched)}
