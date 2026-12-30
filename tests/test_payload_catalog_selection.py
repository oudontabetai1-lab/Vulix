"""開始時の写しと候補列の合成の反証試験。値は無害な記号だけ。"""
from copy import deepcopy
import hashlib

import pytest

from wscan import payload_catalog as catalog
from wscan.injection_point import InjectionPoint
from wscan.scanners.xss import XSSScanner

PATH = "config/default_payloads.yaml"
YAML = b"xss:\n- symbol-builtin\n- symbol-source\n"


def entry(entry_id, value=None, **changes):
    result = {"id": entry_id, "version": 1, "enabled": True, "name": "Symbol", "check": "xss",
              "category": "symbols", "tags": [], "purpose": "", "conditions": {}, **changes}
    if not {"source_ref", "secret_ref"} & set(result):
        result["literal"] = value or entry_id
    return result


def current(*entries, mode="append"):
    refs = [{"entry_id": e["id"], "version": e["version"]} for e in entries]
    return {**catalog.empty_catalog(), "entries": list(entries),
            "sets": [{"id": "symbols", "check": "xss", "mode": mode, "refs": refs}]}


def freeze(data, selection={"xss": "symbols"}, **changes):
    return catalog.freeze_selection(data, selection, **{
        "revision": 3, "sources": {("default", PATH): YAML},
        "builtin": {"xss": ["symbol-builtin"]}, "is_secret": lambda v: False, **changes})


def merge(snapshot, candidates=("symbol-builtin",), **changes):
    return catalog.merge_selection(list(candidates), snapshot["sets"]["xss"], **{
        "point": InjectionPoint.for_url_param("http://127.0.0.1/", "q"),
        "contract": XSSScanner.CONTRACT, "cap": 0, "unsent": lambda v: v, **changes})


def source_ref(ordinal=1, digest=None):
    return {"source": "default", "revision": "builtin", "path": PATH, "key": "xss",
            "ordinal": ordinal, "digest": digest or hashlib.sha256(YAML).hexdigest()}


def test_saved_active_selection_is_never_applied_on_its_own():
    data = current(entry("one"))
    data["active_selection"] = {"xss": "symbols"}
    assert freeze(data, {}) is None
    assert freeze(data, None) is None


def test_disabling_a_newer_version_stops_the_pinned_one():
    data = catalog.disable_entry(current(entry("one"), entry("two")), "one")
    group = freeze(data)["sets"]["xss"]
    assert [i["value"] for i in group["items"]] == ["two"]
    assert group["omitted"] == {"disabled": 1}


def test_unsendable_values_are_counted_and_never_reach_the_snapshot():
    data = current(
        entry("disabled", enabled=False),
        entry("secret-ref", secret_ref="name"),
        entry("transport", conditions={"transport": "httpx"}),
        entry("stale", source_ref=source_ref(digest="0" * 64)),
        entry("range", source_ref=source_ref(ordinal=2)),
        entry("secret"),
        entry("kept", source_ref=source_ref()),
        entry("again", "symbol-source"),
    )
    group = freeze(data, is_secret=lambda v: v == "secret")["sets"]["xss"]
    assert [i["value"] for i in group["items"]] == ["symbol-source"]
    assert group["omitted"] == {"disabled": 1, "secret_ref": 1, "transport_condition": 1,
                                "source_unavailable": 2, "secret": 1, "duplicate": 1}


def test_append_keeps_builtin_order_and_reports_what_the_cap_drops():
    snapshot = freeze(current(entry("same", "symbol-builtin"), entry("one"), entry("two")))
    base = ["symbol-first", "symbol-builtin"]
    assert merge(snapshot, base) == (base + ["one", "two"], {"duplicate": 1})
    assert merge(snapshot, base, cap=3) == (base + ["one"], {"duplicate": 1, "cap": 1})
    assert merge(snapshot, base, cap=1) == (base[:1], {"duplicate": 1, "cap": 2})


def test_replace_uses_set_order_and_refuses_an_empty_start():
    snapshot = freeze(current(entry("two"), entry("one"), mode="replace"))
    assert merge(snapshot) == (["two", "one"], {})
    with pytest.raises(catalog.CatalogError, match="^no_sendable_value$"):
        freeze(current(entry("one", enabled=False), mode="replace"))


def test_already_sent_values_are_removed_from_added_values_too():
    snapshot = freeze(current(entry("one"), entry("two")))
    values, _ = merge(snapshot, [], unsent=lambda v: [x for x in v if x != "one"], cap=1)
    assert values == ["two"]


def test_condition_is_checked_for_each_input():
    snapshot = freeze(current(entry("one", conditions={"carrier": "json"}), entry("two")))
    assert merge(snapshot) == (["symbol-builtin", "two"], {"inapplicable": 1})


def test_provenance_marks_user_values_only():
    snapshot = freeze(current(entry("same", "symbol-builtin"), entry("one")))
    assert catalog.provenance(snapshot, "xss", "one") == {
        "compatibility": "unknown", "entry_id": "one", "version": 1,
        "set_id": "symbols", "revision": 3}
    for snap, check, payload in ((snapshot, "xss", "symbol-builtin"), (snapshot, "xss", "other"),
                                 (snapshot, "sqli", "one"), (None, "xss", "one")):
        assert catalog.provenance(snap, check, payload) is None


@pytest.mark.parametrize("breaker, code", [
    (lambda s: s.pop("sets"), "missing_field"),
    (lambda s: s.update(version=2), "snapshot_version"),
    (lambda s: s["sets"]["xss"]["items"][0].update(value="other"), "snapshot_digest"),
    (lambda s: s["sets"].clear(), "snapshot_digest"),
])
def test_broken_snapshot_is_refused_not_emptied(breaker, code):
    snapshot = freeze(current(entry("one")))
    assert catalog.validate_selection(deepcopy(snapshot)) == snapshot
    breaker(snapshot)
    with pytest.raises(catalog.CatalogError, match=f"^{code}$"):
        catalog.validate_selection(snapshot)


@pytest.mark.parametrize("raw", [None, {}, [], "text"])
def test_non_snapshot_is_refused(raw):
    with pytest.raises(catalog.CatalogError):
        catalog.validate_selection(raw)


def test_a_bad_value_in_a_source_file_drops_only_that_item_and_the_file_is_read_once(monkeypatch):
    raw = (b"xss:\n- symbol-source\n- " + b"a" * (catalog.MAX_VALUE_BYTES + 1)
           + b'\n- "\\ud800"\nsqli: []\n')
    broken = b"xss:\n- 2020-13-45\n"

    def ref(entry_id, data, ordinal, path=PATH):
        source = "community" if data is broken else "default"
        return entry(entry_id, source_ref={"source": source, "revision": "builtin", "path": path, "key": "xss",
                                           "ordinal": ordinal, "digest": hashlib.sha256(data).hexdigest()})

    loads = []
    real = catalog.yaml.safe_load
    monkeypatch.setattr(catalog.yaml, "safe_load", lambda data: loads.append(data) or real(data))
    group = freeze(current(ref("good", raw, 0), ref("long", raw, 1), ref("surrogate", raw, 2),
                           ref("date", broken, 0)),
                   sources={("default", PATH): raw, ("community", PATH): broken})["sets"]["xss"]
    assert [i["value"] for i in group["items"]] == ["symbol-source"]
    assert group["omitted"] == {"invalid_value": 2, "source_unavailable": 1}
    assert len(loads) == 2


def test_an_item_whose_description_looks_secret_is_not_copied():
    group = freeze(current(entry("one", name="has known-secret"), entry("two")),
                   is_secret=lambda v: "known-secret" in v)["sets"]["xss"]
    assert [i["value"] for i in group["items"]] == ["two"]
    assert group["omitted"] == {"secret": 1}
