"""非実行カタログの反証試験。値は無害な記号だけ。"""
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path

import pytest

from wscan import payload_catalog as catalog
from wscan import probe_contract as pc
from wscan.injection_point import InjectionPoint
from wscan.scanner_contract import CapabilityState, Carrier, CarrierCapability, ScannerContract, ValueKind, TransportKind
from tests.test_probe_contract import validate as validate_contract, install_repository_test_seam
from tests.test_probe_contract_applicability import evidence_for, point


def entry(**changes):
    return {"id": "symbol-one", "version": 1, "enabled": True, "name": "Symbol",
            "check": "xss", "category": "symbols", "tags": ["ordinary"],
            "purpose": "A harmless symbol", "conditions": {}, "literal": "symbol-one", **changes}


def current(*entries):
    return {**catalog.empty_catalog(), "entries": list(entries or [entry()])}


def grouped():
    return {**current(entry(), entry(id="symbol-two", literal="symbol-two")),
            "sets": [{"id": "symbols", "check": "xss", "mode": "replace", "refs": [
                {"entry_id": "symbol-one", "version": 1}, {"entry_id": "symbol-two", "version": 1}]}],
            "active_selection": {"xss": "symbols"}}


def test_edit_disable_and_order_are_pure_and_preserve_pinned_versions():
    original = grouped()
    before = deepcopy(original)
    edited = catalog.edit_entry(original, "symbol-one", {"literal": "symbol-three", "tags": ["new"]})
    assert original == before
    assert edited["entries"][-1] == entry(version=2, literal="symbol-three", tags=["new"])
    assert edited["sets"] == original["sets"]
    disabled = catalog.disable_entry(edited, "symbol-one")
    assert disabled["entries"][-1]["version"] == 3
    assert disabled["entries"][-1]["enabled"] is False
    assert edited["entries"][-1]["enabled"] is True
    refs = list(reversed(original["sets"][0]["refs"]))
    reordered = catalog.reorder_set(original, "symbols", refs)
    assert reordered["sets"][0]["refs"] == refs
    refs.clear()
    assert len(reordered["sets"][0]["refs"]) == 2
    assert original == before
    with pytest.raises(catalog.CatalogError, match="^order_membership_changed$"):
        catalog.reorder_set(original, "symbols", [])


def test_validation_and_add_return_deep_copies():
    raw = current()
    valid = catalog.validate(raw)
    valid["entries"][0]["tags"].clear()
    assert raw["entries"][0]["tags"] == ["ordinary"]
    added = entry(id="symbol-two")
    result = catalog.add_entry(raw, added)
    added["tags"].clear()
    assert result["entries"][1]["tags"] == ["ordinary"]
    assert len(raw["entries"]) == 1


@pytest.mark.parametrize("changes,code", [
    ({"version": True}, "invalid_integer"), ({"version": 0}, "invalid_integer"),
    ({"version": 1.0}, "invalid_scalar"), ({"version": float("nan")}, "invalid_scalar"),
    ({"literal": float("inf")}, "invalid_scalar"), ({"enabled": 1}, "invalid_enabled"),
    ({"approved": True}, "unknown_field"), ({"literal": "symbol", "secret_ref": "symbol-ref"}, "value_choice"),
    ({"literal": "a" * 4097}, "invalid_text"), ({"literal": "あ" * 1366}, "value_limit"),
    ({"name": "n" * 257}, "invalid_text"), ({"purpose": "p" * 257}, "invalid_text"),
    ({"tags": ["t"] * 21}, "invalid_list"), ({"tags": ["t" * 65]}, "invalid_text"),
    ({"tags": ["a", "a"]}, "duplicate_tag"), ({"conditions": {"regex": "symbol"}}, "unknown_field"),
    ({"conditions": {"carrier": "url_param"}}, "invalid_condition"),
    ({"conditions": {"value_kind": True}}, "invalid_condition"),
    ({"contract_ref": {"contract_id": "symbol", "version": True, "digest": "a" * 64}}, "invalid_contract_ref"),
])
def test_strict_entry_rejection_has_only_a_code(changes, code):
    with pytest.raises(catalog.CatalogError) as error:
        catalog.validate(current(entry(**changes)))
    assert str(error.value) == code


@pytest.mark.parametrize("value", [True, 1.0, 0, 2, "1"])
def test_schema_version_is_exact_integer(value):
    with pytest.raises(catalog.CatalogError):
        catalog.validate({**current(), "schema_version": value})


def test_duplicate_entry_identity_not_new_versions():
    with pytest.raises(catalog.CatalogError, match="^duplicate_entry$"):
        catalog.validate(current(entry(), entry()))
    assert len(catalog.validate(current(entry(), entry(version=2)))["entries"]) == 2


def test_limits_accept_boundary_then_reject_excess():
    valid = current(*(entry(id=f"symbol-{i}") for i in range(1000)))
    assert len(catalog.validate(valid)["entries"]) == 1000
    with pytest.raises(catalog.CatalogError, match="^invalid_list$"):
        catalog.add_entry(valid, entry(id="extra"))
    # 参照上限は項目上限とは別に検証する。
    valid["sets"] = [{"id": f"set-{i}", "check": "xss", "mode": "append", "refs": []} for i in range(100)]
    valid["sets"][0]["refs"] = [{"entry_id": e["id"], "version": 1} for e in valid["entries"]]
    catalog.validate(valid)
    too_many = deepcopy(valid)
    too_many["sets"].append({"id": "extra", "check": "xss", "mode": "append", "refs": []})
    with pytest.raises(catalog.CatalogError, match="^invalid_list$"):
        catalog.validate(too_many)
    valid["sets"][0]["refs"].append({"entry_id": "symbol-0", "version": 1})
    with pytest.raises(catalog.CatalogError, match="^invalid_list$"):
        catalog.validate(valid)


def test_catalog_byte_and_depth_limits(monkeypatch):
    raw = current()
    size = len(catalog._bytes(raw))
    monkeypatch.setattr(catalog, "MAX_BYTES", size)
    catalog.validate(raw)
    monkeypatch.setattr(catalog, "MAX_BYTES", size - 1)
    with pytest.raises(catalog.CatalogError, match="^catalog_limit$"):
        catalog.validate(raw)
    nested = None
    for _ in range(catalog.MAX_DEPTH + 2):
        nested = [nested]
    with pytest.raises(catalog.CatalogError, match="^depth_limit$"):
        catalog.validate({"nested": nested})


@pytest.mark.parametrize("mutation,code", [
    (lambda c: c.update(extra="symbol"), "unknown_field"),
    (lambda c: c["sets"].append(deepcopy(c["sets"][0])), "duplicate_set"),
    (lambda c: c["sets"][0]["refs"].append(deepcopy(c["sets"][0]["refs"][0])), "duplicate_ref"),
    (lambda c: c["sets"][0]["refs"][0].update(version=2), "missing_entry_ref"),
    (lambda c: c["sets"][0].update(mode="automatic"), "invalid_mode"),
    (lambda c: c["sets"][0].update(check="sqli"), "check_mismatch"),
    (lambda c: c["active_selection"].update(xss="absent"), "invalid_selection_ref"),
    (lambda c: c["entries"][0]["conditions"].update(script="symbol"), "unknown_field"),
])
def test_set_and_selection_invariants(mutation, code):
    raw = grouped()
    mutation(raw)
    with pytest.raises(catalog.CatalogError, match=f"^{code}$"):
        catalog.validate(raw)


def test_yaml_projection_matches_repository_without_copying_values():
    root = Path(__file__).resolve().parents[1]
    expected = {
        "default": {"sqli": 86, "xss": 75, "os": 80, "ssti": 39, "header_injection": 14,
                    "path_traversal": 37, "open_redirect": 14, "ssrf": 14},
        "community": {"xss": 209, "sqli": 244, "os": 398, "path_traversal": 792},
    }
    for source, counts in expected.items():
        path = f"config/{source}_payloads.yaml"
        raw = (root / path).read_bytes()
        projected = catalog.project_yaml(raw, source=source, path=path, revision="fixture-base")
        assert {r["source_ref"]["key"]: r["count"] for r in projected} == counts
        for record in projected:
            assert record["source_ref"]["digest"] == hashlib.sha256(raw).hexdigest()
            assert record["source_ref"]["path"] == path
            assert record["source_ref"]["revision"] == "fixture-base"
            assert [r["ordinal"] for r in record["refs"]] == list(range(record["count"]))
            assert record["supported"] == (record["source_ref"]["key"] in catalog.STANDARD_CHECKS)
            assert set(record) == {"source_ref", "count", "supported", "reason_code", "refs"}


def test_projection_unknown_is_not_zero_and_user_copy_keeps_reference():
    raw = b'xss: [symbol-one, symbol-two]\nother: {dynamic: symbol}\n'
    records = catalog.project_yaml(raw, source="default", path="config/symbols.yaml", revision="fixture")
    assert records[1]["count"] is None
    assert records[1]["reason_code"] == "source_count_unknown"
    ref = records[0]["refs"][1]
    original = deepcopy(records)
    copied = catalog.copy_builtin(catalog.empty_catalog(), ref, entry_id="copy", name="Copy", check="xss", category="symbols")
    assert copied["entries"][0]["source_ref"] == ref
    assert "literal" not in copied["entries"][0]
    assert records == original
    ref["ordinal"] = 0
    assert copied["entries"][0]["source_ref"]["ordinal"] == 1


def test_scanner_projection_counts_known_collections_and_marks_remainder_unknown():
    root = Path(__file__).resolve().parents[1]
    files = sorted((root / "wscan/scanners").glob("*.py"))
    sources = {p.relative_to(root).as_posix(): p.read_bytes() for p in files}
    records = catalog.project_scanner_sources(sources, revision="fixture-base")
    known = {(r["source_ref"]["path"], r["source_ref"]["key"]): r for r in records}
    for filename, name, count in [("ssti", "SSTI_PROBES", 8), ("ldap_injection", "_LDAP_PAYLOADS", 9),
                                   ("header_injection", "CRLF_PAYLOADS", 6), ("xxe", "_XXE_PAYLOADS", 5)]:
        record = known[(f"wscan/scanners/{filename}.py", name)]
        assert record["count"] == count
        assert record["line"] > 0
        assert record["supported"] is False
    assert {r["source_ref"]["path"] for r in records if r["count"] is None} == set(sources)
    assert all(not r["supported"] for r in records)
    assert "literal" not in json.dumps(records)


def test_nonstandard_source_cannot_be_placed_in_set():
    raw = grouped()
    raw["entries"][0].pop("literal")
    raw["entries"][0]["source_ref"] = {"source": "scanner", "revision": "fixture", "path": "wscan/scanners/xss.py",
                                          "key": "SYMBOLS", "ordinal": 0, "digest": "a" * 64}
    with pytest.raises(catalog.CatalogError, match="^unsupported_set_source$"):
        catalog.validate(raw)


@pytest.mark.parametrize("change,code", [
    ({"ordinal": True}, "invalid_integer"), ({"ordinal": -1}, "invalid_integer"),
    ({"path": "../symbols.yaml"}, "invalid_source_path"), ({"path": "/symbols.yaml"}, "invalid_source_path"),
    ({"digest": "symbol"}, "invalid_digest"), ({"source": "unknown"}, "invalid_source"),
    ({"revision": ""}, "invalid_id"), ({"approved": True}, "unknown_field"),
])
def test_source_references_are_strict_and_never_authority(change, code):
    ref = {"source": "default", "revision": "fixture", "path": "config/symbols.yaml", "key": "xss",
           "ordinal": 0, "digest": "a" * 64, **change}
    with pytest.raises(catalog.CatalogError, match=f"^{code}$"):
        catalog.copy_builtin(catalog.empty_catalog(), ref, entry_id="copy", name="Copy", check="xss", category="symbols")


def test_dynamic_inventory_and_invalid_sources_are_not_empty_successes():
    sources = {"wscan/scanners/symbols.py": b'SYMBOLS = ["symbol", *other]\nOTHER = [f"{name}", "symbol"]\n'}
    records = catalog.project_scanner_sources(sources, revision="fixture")
    assert [r["count"] for r in records] == [None, 2, None]
    with pytest.raises(catalog.CatalogError, match="^invalid_source_yaml$"):
        catalog.project_yaml(b"[", source="default", path="config/symbols.yaml", revision="fixture")
    with pytest.raises(catalog.CatalogError, match="^invalid_source_python$"):
        catalog.project_scanner_sources({"wscan/scanners/symbols.py": b"["}, revision="fixture")


def scanner(state=CapabilityState.SUPPORTED):
    return ScannerContract(frozenset(), (CarrierCapability(Carrier.JSON, state,
                           frozenset({ValueKind.STRING}), frozenset({TransportKind.HTTPX})),))


def test_compatibility_distinguishes_unknown_unavailable_unsupported_and_inapplicable():
    ip = point()
    assert catalog.compatibility(entry(), ip, scanner())["status"] == "unknown"
    assert catalog.compatibility(entry(enabled=False), ip, scanner())["status"] == "unavailable"
    assert catalog.compatibility(entry(), ip, scanner(CapabilityState.UNSUPPORTED))["status"] == "unsupported"
    assert catalog.compatibility(entry(), point(ValueKind.OBJECT), scanner())["status"] == "inapplicable"
    assert catalog.compatibility(entry(), point(ValueKind.UNKNOWN), scanner())["status"] == "unknown"
    assert catalog.compatibility(entry(conditions={"carrier": "query"}), ip, scanner())["status"] == "inapplicable"
    assert catalog.compatibility(entry(conditions={"operation_id": "different"}), ip, scanner())["status"] == "inapplicable"
    assert catalog.compatibility(entry(conditions={"pointer": "/different"}), ip, scanner())["status"] == "inapplicable"
    assert catalog.compatibility(entry(conditions={"transport": "httpx"}), ip, scanner())["status"] == "unknown"
    assert catalog.compatibility(entry(), None, None)["status"] == "unknown"
    assert catalog.compatibility(entry(check="ssti"), ip, scanner())["status"] == "unsupported"
    secret = entry()
    secret.pop("literal")
    secret["secret_ref"] = "symbol-reference"
    assert catalog.compatibility(secret, ip, scanner(), secret_available=False)["status"] == "unavailable"
    assert catalog.compatibility(secret, ip, scanner())["reason_code"] == "value_reference_availability_unknown"
    assert catalog.compatibility(entry(), ip, scanner(), evidence=evidence_for(ip, TransportKind.PLAYWRIGHT))["status"] == "unsupported"


def test_contract_resolution_cannot_create_approval_and_delegates_existing_assessment(monkeypatch):
    contract = validate_contract().contract
    ref = asdict(pc.contract_ref(contract))
    registry = pc.ContractRegistry((pc.ContractRecord(contract, "active"),))
    item = entry(contract_ref=ref)
    ip = point()
    facts = evidence_for(ip)
    before = pc.production_reference_snapshot()
    result = catalog.compatibility(item, ip, scanner(), registry=registry, evidence=facts)
    assert result == {"status": "unknown", "reason_code": "reference_not_approved"}
    assert pc.production_reference_snapshot() == before
    assert before.approved_refs == ()
    # repository 側の将来の承認を模擬するだけで、import 入口は増やさない。
    install_repository_test_seam(monkeypatch, contract)
    assert catalog.compatibility(item, ip, scanner(), registry=registry, evidence=facts) == {
        "status": "applicable", "reason_code": "caller_facts_match_non_activating"}
    disabled = pc.ContractRegistry((pc.ContractRecord(contract, "disabled"),))
    assert catalog.compatibility(item, ip, scanner(), registry=disabled, evidence=facts)["status"] == "unavailable"
    changed = entry(contract_ref={**ref, "digest": "b" * 64})
    assert catalog.compatibility(changed, ip, scanner(), registry=registry, evidence=facts)["reason_code"] == "contract_digest_mismatch"
    assert catalog.compatibility(item, ip, scanner(), registry=registry)["reason_code"] == "applicability_evidence_missing"


@pytest.mark.parametrize("operation", ["add", "edit", "copy", "order"])
@pytest.mark.parametrize("kind", ["deep", "generator"])
def test_edit_boundaries_validate_before_copy(operation, kind):
    bad = (x for x in ())
    if kind == "deep":
        bad = None
        for _ in range(2000):
            bad = [bad]
    with pytest.raises(catalog.CatalogError):
        if operation == "add":
            catalog.add_entry(current(), bad)
        elif operation == "edit":
            catalog.edit_entry(current(), "symbol-one", {"literal": bad})
        elif operation == "copy":
            catalog.copy_builtin(current(), bad, entry_id="copy", name="Copy", check="xss", category="symbols")
        else:
            catalog.reorder_set(grouped(), "symbols", bad)


def test_contract_check_mismatch_is_inapplicable():
    contract = validate_contract().contract
    registry = pc.ContractRegistry((pc.ContractRecord(contract, "active"),))
    result = catalog.compatibility(entry(check="sqli", contract_ref=asdict(pc.contract_ref(contract))),
                                   point(), scanner(), registry=registry, evidence=evidence_for(point()))
    assert result == {"status": "inapplicable", "reason_code": "contract_check_mismatch"}


def test_source_check_mismatch_rejected_without_set_and_all_real_refs_validate():
    root = Path(__file__).resolve().parents[1]
    for source, total in (("default", 359), ("community", 1643)):
        path = f"config/{source}_payloads.yaml"
        records = catalog.project_yaml((root / path).read_bytes(), source=source, path=path, revision="fixture")
        assert sum(r["count"] for r in records) == total
        for record in records:
            for ref in record["refs"]:
                catalog.copy_builtin(catalog.empty_catalog(), ref, entry_id="copy", name="Copy",
                                     check=ref["key"], category="symbols")
        with pytest.raises(catalog.CatalogError, match="^source_check_mismatch$"):
            catalog.copy_builtin(current(), records[0]["refs"][0], entry_id="copy", name="Copy",
                                 check="different", category="symbols")


@pytest.mark.parametrize("conditions", [{"transport": "httpx", "carrier": "query"},
                                        {"carrier": "query", "transport": "httpx"}])
def test_deterministic_mismatch_precedes_missing_transport(conditions):
    assert catalog.compatibility(entry(conditions=conditions), point(ValueKind.UNKNOWN), scanner()) == {
        "status": "inapplicable", "reason_code": "condition_not_matched"}


@pytest.mark.parametrize("field", ["evidence", "registry", "point", "scanner", "value_kind"])
def test_invalid_context_raises_catalog_error(field):
    kwargs = {"point": point(), "scanner": scanner()}
    if field == "value_kind":
        kwargs["point"] = replace(point(), value_kind="string")
    else:
        kwargs[field] = object()
    with pytest.raises(catalog.CatalogError, match="^invalid_compatibility_context$"):
        catalog.compatibility(entry(), **kwargs)


def test_inventory_input_parse_recursion_and_long_names_are_bounded(monkeypatch):
    with pytest.raises(catalog.CatalogError):
        catalog.project_scanner_sources([], revision="fixture")
    with pytest.raises(catalog.CatalogError):
        catalog.project_scanner_sources({"symbols.py": ("A" * 257 + " = []").encode()}, revision="fixture")
    def recursive(*args):
        raise RecursionError()
    monkeypatch.setattr(catalog.ast, "parse", recursive)
    with pytest.raises(catalog.CatalogError, match="^invalid_source_python$"):
        catalog.project_scanner_sources({"symbols.py": b"A = []"}, revision="fixture")
