"""Schema, trust and provenance falsification; no scanner method is executed."""
import ast
from copy import deepcopy
from dataclasses import FrozenInstanceError, fields, replace
import hashlib
import json
from pathlib import Path

import pytest

from wscan import probe_contract as pc
from wscan.scanner_contract import CapabilityState, Carrier, TransportKind, ValueKind
from wscan.scanners.xss import XSSScanner
from wscan.verification_model import ProbeKind


SOURCE_REF = "wscan/scanners/xss.py#XSSScanner._scan_json_reflection"
SOURCE_DIGEST = "5e2423cc4df7e07c23cf81bf8308315a4b19cee2e33cc4ef602616289c35a672"


def raw_ref(kind, name=None):
    name = name or "fixture." + kind
    return {"kind": kind, "ref_id": name, "version": 1,
            "digest": hashlib.sha256(name.encode()).hexdigest()}


def raw_contract():
    """Unapproved descriptions grounded in an existing reflection-only path."""
    return {
        "schema_version": 1, "contract_id": "fixture.xss-json-reflection", "version": 1,
        "check_type": "xss", "intent_ref": raw_ref("intent", "xss-json-reflection"),
        "purpose": "probe",
        "action_ref": {**raw_ref("action", "xss.json-reflection-source"), "digest": SOURCE_DIGEST},
        "trigger_ref": raw_ref("trigger", "json-input-submit"),
        "expected_effect_ref": raw_ref("effect", "unencoded-html-reflection-vs-baseline"),
        "observer_ref": raw_ref("observer", "renderable-html-body-and-reflection-context"),
        "oracle_ref": raw_ref("oracle", "xss_payload_oracle"),
        "control_refs": [raw_ref("control", "baseline-comparison")],
        "applicability": [{"carrier": "json", "value_kinds": ["string"],
                           "permitted_transports": ["httpx"], "prerequisite_refs": []}],
        "provenance": {"source_kind": "scanner", "source_ref": SOURCE_REF,
                       "source_version": "1", "license_ref": "MIT"},
        "decision_rule_version": "1",
    }


def validate(raw=None, scanner=None, authority=None):
    return pc.validate_contract(
        raw if raw is not None else raw_contract(),
        authority if authority is not None else pc.production_reference_snapshot(),
        scanner=scanner if scanner is not None else XSSScanner.CONTRACT,
    )


def all_refs(contract):
    return tuple(getattr(contract, name) for name in (
        "intent_ref", "action_ref", "trigger_ref", "expected_effect_ref", "observer_ref", "oracle_ref"
    )) + contract.control_refs + tuple(
        ref for row in contract.applicability for ref in row.prerequisite_refs
    )


def fake_authority(contract, *, status="active"):
    """An independently constructed snapshot is UNTRUSTED to the production seam."""
    refs = tuple(dict.fromkeys(all_refs(contract)))
    return pc.TrustedReferenceSnapshot(
        "fixture.authority", 1, refs,
        tuple((ref.kind, ref.ref_id, ref.version, status) for ref in refs),
    )


def install_repository_test_seam(monkeypatch, contract, *, status="active"):
    """Simulate later code review by replacing code-owned data, never via import.

    Arbitrary same-process module replacement is explicitly outside this boundary.
    These positives test conjunction logic, not production activation or real facts.
    """
    authority = fake_authority(contract, status=status)
    monkeypatch.setattr(pc, "_PRODUCTION_AUTHORITY", authority)
    return authority


def test_group1_nested_mutation_cannot_change_contract_or_digest():
    raw = raw_contract()
    contract = validate(raw).contract
    canonical = pc.canonical_contract_bytes(contract)
    ref = pc.contract_ref(contract)

    def mutate(value):
        if isinstance(value, dict):
            for child in list(value.values()):
                mutate(child)
            value.clear()
            value["changed"] = True
        elif isinstance(value, list):
            for child in list(value):
                mutate(child)
            value[:] = ["changed"]

    mutate(raw)
    assert pc.canonical_contract_bytes(contract) == canonical
    assert pc.contract_ref(contract) == ref
    assert isinstance(contract.applicability, tuple)
    assert isinstance(contract.applicability[0].value_kinds, frozenset)
    with pytest.raises(FrozenInstanceError):
        contract.provenance.source_ref = "changed"
    with pytest.raises(AttributeError):
        contract.applicability[0].value_kinds.add(ValueKind.INTEGER)
    with pytest.raises(TypeError):
        contract.control_refs[0] = contract.intent_ref
    refs = list(all_refs(contract))
    lifecycle = [[r.kind, r.ref_id, r.version, "active"] for r in refs]
    snapshot = pc.TrustedReferenceSnapshot("fixture.authority", 1, refs, lifecycle)
    before = snapshot
    refs.clear()
    lifecycle[0][3] = "disabled"
    lifecycle.clear()
    assert snapshot == before
    assert snapshot.approved_refs and snapshot.lifecycle[0][3] == "active"
    with pytest.raises(FrozenInstanceError):
        snapshot.approved_refs[0].digest = "0" * 64


@pytest.mark.parametrize("field", ["schema_version", "version"])
@pytest.mark.parametrize("value", [True, False, 0, -1, 1.0, "1", None, 2**40])
def test_group2_exact_integer_versions(field, value):
    raw = raw_contract()
    raw[field] = value
    with pytest.raises(pc.ContractError):
        validate(raw)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), object(), b"bytes"])
def test_group2_hostile_nested_objects(value):
    raw = raw_contract()
    raw["metadata"] = {"nested": [value]}
    with pytest.raises(pc.ContractError) as error:
        validate(raw)
    assert len(str(error.value)) < 80
    assert "nested" not in str(error.value)


@pytest.mark.parametrize("container", [dict, list])
def test_group2_cycles_reject_without_echo(container):
    raw = raw_contract()
    cyclic = container()
    if isinstance(cyclic, dict):
        cyclic["self"] = cyclic
    else:
        cyclic.append(cyclic)
    raw["metadata"] = cyclic
    with pytest.raises(pc.ContractError, match="cyclic_structure"):
        validate(raw)


@pytest.mark.parametrize("change", [
    lambda r: r.update(unexpected="opaque-canary"),
    lambda r: r["intent_ref"].update(kind="invented"),
    lambda r: r["intent_ref"].update(digest="A" * 64),
    lambda r: r["intent_ref"].update(digest="0" * 63),
    lambda r: r["intent_ref"].update(version=True),
    lambda r: r["oracle_ref"].update(kind="effect"),
    lambda r: r["control_refs"].append(deepcopy(r["control_refs"][0])),
    lambda r: r["applicability"].append(deepcopy(r["applicability"][0])),
    lambda r: r["applicability"][0].update(permitted_transports=[]),
    lambda r: r["applicability"][0].update(value_kinds=["string", "string"]),
    lambda r: r["applicability"][0].update(value_kinds=["unknown"]),
    lambda r: r.update(purpose="confirm"),
    lambda r: r.update(schema_version=2),
    lambda r: r.update(contract_id="a" * 129),
    lambda r: r.update(control_refs=[raw_ref("control", "item" + str(i)) for i in range(129)]),
    lambda r: r.update(description="a" * 2049),
])
def test_group2_strict_schema_rejects_unknown_duplicates_and_limits(change):
    raw = raw_contract()
    change(raw)
    with pytest.raises(pc.ContractError) as error:
        validate(raw)
    assert "opaque-canary" not in str(error.value)


def test_group2_depth_byte_limits_and_direct_constructors():
    raw = raw_contract()
    nested = []
    for _ in range(18):
        nested = [nested]
    raw["metadata"] = nested
    with pytest.raises(pc.ContractError, match="structure_limit"):
        validate(raw)
    raw["metadata"] = ["x" * 2048 for _ in range(40)]
    with pytest.raises(pc.ContractError, match="byte_limit"):
        validate(raw)
    with pytest.raises(pc.ContractError):
        pc.RegistryRef(pc.RefKind.INTENT, "id", True, "0" * 64)
    with pytest.raises(pc.ContractError):
        pc.RegistryRef("intent", "id", 1, "0" * 64)
    with pytest.raises(pc.ContractError):
        pc.ContractRef("id", 1, "bad")
    with pytest.raises(pc.ContractError):
        pc.ApplicabilityRow(Carrier.JSON, [ValueKind.STRING], [], [])


def test_group3_production_empty_unknown_and_canonical_roundtrip():
    validation = validate()
    assert (validation.status, validation.reason_code) == ("unknown", "reference_not_approved")
    assert pc.production_reference_snapshot().approved_refs == ()
    contract = validation.contract
    assert contract.purpose is ProbeKind.PROBE
    canonical = pc.canonical_contract_bytes(contract)
    assert canonical == pc.canonical_contract_bytes(validate(json.loads(canonical)).contract)
    assert pc.contract_ref(contract).digest == hashlib.sha256(canonical).hexdigest()
    reordered = dict(reversed(list(raw_contract().items())))
    assert pc.canonical_contract_bytes(validate(reordered).contract) == canonical
    for kind in ("builtin", "scanner", "curated", "user"):
        raw = raw_contract()
        raw["provenance"]["source_kind"] = kind
        assert validate(raw).status == "unknown"


@pytest.mark.parametrize("status", ["deprecated", "disabled"])
def test_group3_lifecycle_historical_refs_and_new_selection(monkeypatch, status):
    contract = validate().contract
    authority = install_repository_test_seam(monkeypatch, contract, status=status)
    for ref in all_refs(contract):
        assert pc.lookup_approved_ref(ref, authority, new_selection=False).status == "resolved"
        assert pc.lookup_approved_ref(ref, authority, new_selection=True).status == "unavailable"
    registry = pc.ContractRegistry([pc.ContractRecord(contract, status)])
    pinned = pc.contract_ref(contract)
    assert pc.resolve_contract(pinned, registry, new_selection=False).contract == contract
    assert pc.resolve_contract(pinned, registry, new_selection=True).status == "unavailable"
    changed = replace(contract, version=2, restored_from=pinned)
    assert pc.contract_ref(changed) != pinned
    assert pc.resolve_contract(pc.contract_ref(changed), registry, new_selection=False).status == "unknown"
    assert pc.resolve_contract(replace(pinned, digest="0" * 64), registry, new_selection=False).status == "unknown"
    assert pc.resolve_contract(replace(pinned, version=999), registry, new_selection=False).status == "unknown"
    with pytest.raises(pc.ContractError, match="duplicate_contract_version"):
        pc.ContractRegistry([pc.ContractRecord(contract, "active"),
                             pc.ContractRecord(replace(contract, decision_rule_version="2"), "active")])
    with pytest.raises(pc.ContractError, match="restore_requires_new_version"):
        replace(contract, restored_from=pinned)


def test_group3_reference_version_digest_role_and_authority_identity(monkeypatch):
    contract = validate().contract
    authority = install_repository_test_seam(monkeypatch, contract)
    ref = contract.action_ref
    assert pc.lookup_approved_ref(ref, authority, new_selection=True).status == "resolved"
    assert pc.lookup_approved_ref(replace(ref, version=2), authority, new_selection=False).status == "unknown"
    assert pc.lookup_approved_ref(replace(ref, digest="0" * 64), authority, new_selection=False).status == "unknown"
    assert pc.lookup_approved_ref(replace(ref, kind=pc.RefKind.ORACLE), authority, new_selection=False).status == "unknown"
    copied = replace(authority)
    assert copied == authority
    assert pc.lookup_approved_ref(ref, copied, new_selection=False).reason_code == "untrusted_authority"
    with pytest.raises(pc.ContractError):
        pc.lookup_approved_ref(ref, authority, new_selection=1)
    with pytest.raises(pc.ContractError, match="duplicate_reference_version"):
        pc.TrustedReferenceSnapshot("fixture.authority", 1, [ref, replace(ref, digest="0" * 64)], [])


@pytest.mark.parametrize("key", ["reviewed", "approved", "authority_id", "registry_revision",
                                  "lifecycle", "trusted", "registry", "entries"])
@pytest.mark.parametrize("location", ["contract", "ref", "provenance", "import"])
def test_group3_import_formats_cannot_self_approve(key, location):
    authority = pc.production_reference_snapshot()
    raw = raw_contract()
    if location == "import":
        imported = {"refs": [raw_ref("intent")], key: True}
        with pytest.raises(pc.ContractError, match="unknown_keys"):
            pc.parse_imported_refs(imported)
    else:
        target = raw if location == "contract" else raw["intent_ref" if location == "ref" else "provenance"]
        target[key] = True
        with pytest.raises(pc.ContractError, match="unknown_keys"):
            validate(raw)
    assert pc.production_reference_snapshot() is authority
    assert authority.approved_refs == ()


@pytest.mark.parametrize("raw", [
    "reviewed,true\nintent,xss", "approved=true", b'{"reviewed":true}',
    {"refs": [{**raw_ref("intent"), "reviewed": True}]},
    {"refs": [raw_ref("invented")]},
])
def test_group3_unparsed_csv_text_and_untrusted_semantics_are_not_authority(raw):
    with pytest.raises(pc.ContractError):
        pc.parse_imported_refs(raw)


def test_group3_imported_refs_are_pinned_copies_not_registry_entries():
    raw = {"refs": [raw_ref("intent")]}
    imported = pc.parse_imported_refs(raw)
    raw["refs"][0]["digest"] = "0" * 64
    assert imported.refs[0].digest != "0" * 64
    assert pc.lookup_approved_ref(imported.refs[0], pc.production_reference_snapshot(),
                                  new_selection=True).status == "unknown"


def test_group6_grounded_source_locator_digest_and_non_activation(monkeypatch):
    root = Path(__file__).resolve().parents[1]
    source = (root / "wscan/scanners/xss.py").read_text()
    tree = ast.parse(source)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "XSSScanner")
    method = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef)
                  and node.name == "_scan_json_reflection")
    # Preserve original indentation and final newline, matching the pinned locator.
    method_source = "".join(source.splitlines(keepends=True)[method.lineno - 1:method.end_lineno])
    assert hashlib.sha256(method_source.encode()).hexdigest() == SOURCE_DIGEST
    assert "renderable_html_body(pair)" in method_source
    assert "_analyze_reflection(body, payload, baseline_body)" in method_source
    assert '"xss_payload_oracle"' in method_source
    assert '"HTML-renderable JSON response reflection comparison"' in method_source
    contract = validate().contract
    assert contract.provenance.source_ref == SOURCE_REF
    assert contract.action_ref.digest == SOURCE_DIGEST
    assert validate().status == "unknown"
    authority = install_repository_test_seam(monkeypatch, contract)
    changed = raw_contract()
    changed["action_ref"]["digest"] = "0" * 64
    assert validate(changed, authority=authority).status == "unknown"
    # The test seam does not promote a different source pin into approval.
    assert hashlib.sha256((method_source + "\n").encode()).hexdigest() != SOURCE_DIGEST


@pytest.mark.parametrize("field", ["source_ref", "source_version", "license_ref"])
@pytest.mark.parametrize("secret", ["CANARY_SECRET_SESSION_VALUE", "https://example.test/?password=canary",
                                     "Bearer canary", "session:opaque-value"])
def test_group8_provenance_rejects_raw_or_sensitive_context_without_echo(field, secret):
    raw = raw_contract()
    raw["provenance"][field] = secret
    with pytest.raises(pc.ContractError) as error:
        validate(raw)
    assert secret not in str(error.value)
    assert len(str(error.value)) < 80


def test_group8_public_module_has_no_effects_or_confirmation_surface():
    source = Path(pc.__file__).read_text()
    tree = ast.parse(source)
    imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert imports <= {"__future__", "collections.abc", "dataclasses", "enum", "injection_point",
                       "scanner_contract", "verification_model"}
    assert {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
            for alias in node.names} <= {"hashlib", "json", "math", "re"}
    assert not {"open", "eval", "exec", "__import__"} & {
        node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not {"Finding", "VerificationResult", "VerificationState", "Hypothesis"} & set(vars(pc))
    assert all(field.name not in ("confirmed", "finding", "verification", "payload")
               for field in fields(pc.ApplicabilityResult))


def test_group4_validation_cannot_widen_capability():
    for changes, expected_code in (
        ({"permitted_transports": ["playwright"]}, "transport_exceeds_capability"),
        ({"value_kinds": ["object"]}, "value_kinds_exceed_capability"),
    ):
        raw = raw_contract()
        raw["applicability"][0].update(changes)
        with pytest.raises(pc.ContractError, match=expected_code):
            validate(raw)


def test_group4_duplicate_distinct_carrier_rows_reject_specifically():
    raw = raw_contract()
    raw["applicability"].append({
        "carrier": "json",
        "value_kinds": ["string"],
        "permitted_transports": ["httpx"],
        "prerequisite_refs": [raw_ref("prerequisite", "fixture.extra-prereq")],
    })
    with pytest.raises(pc.ContractError, match="duplicate_or_missing_carrier"):
        validate(raw)


@pytest.mark.parametrize("state", [CapabilityState.PLANNED, CapabilityState.UNSUPPORTED])
def test_group4_validation_rejects_non_supported_capability_state(state):
    caps = tuple(
        replace(cap, state=state, value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.HTTPX}))
        if cap.carrier is Carrier.JSON else cap
        for cap in XSSScanner.CONTRACT.capabilities
    )
    scanner = replace(XSSScanner.CONTRACT, capabilities=caps)
    with pytest.raises(pc.ContractError, match="capability_not_supported"):
        validate(scanner=scanner)


def test_group8_live_scanner_identifiers_and_code_locators_are_accepted():
    for check_type in ("session", "secret_leak"):
        raw = raw_contract()
        raw["check_type"] = check_type
        raw["applicability"][0]["prerequisite_refs"] = [raw_ref("prerequisite", "auth_session")]
        raw["provenance"]["source_ref"] = "wscan/scanners/jwt_scanner.py#JWTScanner._probe_token"
        validation = validate(raw)
        assert validation.contract.check_type == check_type
        assert validation.contract.applicability[0].prerequisite_refs[0].ref_id == "auth_session"
        assert validation.contract.provenance.source_ref == "wscan/scanners/jwt_scanner.py#JWTScanner._probe_token"
        assert validation.status == "unknown"
    ref = "a" * 64
    assert pc.GateEvidence("denied", "session_expired", ref, 1, 1).reason_code == "session_expired"
    assert pc.GateEvidence("denied", "protected_token", ref, 1, 1).reason_code == "protected_token"


def test_negative_controls_detect_trust_and_capability_widening(monkeypatch):
    """The invariants must fail when each protective boundary is knocked out."""
    def assert_unapproved():
        assert validate().status == "unknown"

    assert_unapproved()
    with monkeypatch.context() as patch:
        patch.setattr(pc, "lookup_approved_ref", lambda *a, **kw: pc.RefLookup("resolved", "injected"))
        with pytest.raises(AssertionError):
            assert_unapproved()

    raw = raw_contract()
    raw["applicability"][0]["permitted_transports"] = ["playwright"]

    def assert_ceiling():
        with pytest.raises(pc.ContractError, match="exceeds_capability"):
            validate(raw)

    assert_ceiling()
    with monkeypatch.context() as patch:
        patch.setattr(pc, "_ceiling", lambda *args: None)
        with pytest.raises(pytest.fail.Exception):
            assert_ceiling()
