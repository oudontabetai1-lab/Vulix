"""Applicability checks are caller-fact validation, never send authorization."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict, fields, replace

import pytest

from wscan import probe_contract as pc
from wscan.injection_point import InjectionPoint, compute_operation_id
from wscan.scanner_contract import CapabilityState, Carrier, TransportKind, ValueKind
from wscan.scanners.file_upload import FileUploadScanner
from wscan.scanners.xss import XSSScanner
from wscan.verification_model import Hypothesis, HypothesisSource, VerificationResult, VerificationState

from tests.test_probe_contract import (
    fake_authority, install_repository_test_seam, raw_contract, raw_ref, validate,
)


def point(kind=ValueKind.STRING):
    return InjectionPoint.for_json_body(
        "POST", "https://fixture.invalid/items", "/name", template_id="template-one",
        template_digest="a" * 16, operation_id="operation-one", value_kind=kind,
    )


def evidence_for(ip, selected=TransportKind.HTTPX):
    ref = pc.point_reference(ip)
    op_ref = pc.operation_reference(ip.operation_id) if ip.operation_id else ""
    passed = pc.GateEvidence("passed", "checked", ref, 1, 1)
    return pc.ApplicabilityEvidence(
        1, ref, op_ref, ip.carrier, ip.value_kind,
        passed, passed, passed,
        pc.TemplateEvidence("resolved", ip.template_id, ip.template_digest, ip.template_digest, ref),
        passed, selected,
        replace(passed, context_ref=pc.transport_reference(ref, selected)), 1, (),
    )


def assess(contract, ip, evidence, authority=None, scanner=None, *, new_selection=True):
    return pc.assess_applicability(
        contract, ip, scanner if scanner is not None else XSSScanner.CONTRACT,
        authority if authority is not None else pc.production_reference_snapshot(),
        evidence, new_selection=new_selection,
    )


@pytest.fixture
def approved_case(monkeypatch):
    contract = validate().contract
    authority = install_repository_test_seam(monkeypatch, contract)
    ip = point()
    return contract, authority, ip, evidence_for(ip)


def test_group5_actual_xss_fixture_is_never_activatable_by_imported_registry():
    contract = validate().contract
    ip = point()
    evidence = evidence_for(ip)
    cap = XSSScanner.CONTRACT.capability(ip.carrier)
    assert (cap.state, cap.value_kinds, cap.transports) == (
        CapabilityState.SUPPORTED, frozenset({ValueKind.STRING}), frozenset({TransportKind.HTTPX})
    )
    result = assess(contract, ip, evidence)
    assert (result.status, result.reason_code) == ("unknown", "reference_not_approved")
    imported_registry = fake_authority(contract)
    assert assess(contract, ip, evidence, imported_registry).reason_code == "untrusted_authority"
    assert pc.production_reference_snapshot().approved_refs == ()


def test_group7_passing_fake_facts_only_check_conjunction_not_real_scope(approved_case):
    contract, authority, ip, evidence = approved_case
    result = assess(contract, ip, evidence, authority)
    assert (result.status, result.reason_code) == ("applicable", "caller_facts_match_non_activating")
    assert result.contract_ref == pc.contract_ref(contract)
    assert result.transport is TransportKind.HTTPX
    # Facts above were made up by this test. No authentication, sends or findings.
    assert not hasattr(result, "confirmed")
    assert not hasattr(result, "send")
    assert not isinstance(result, VerificationResult)
    unconfirmed = VerificationResult(VerificationState.SKIPPED)
    assert not unconfirmed.confirmed


@pytest.mark.parametrize("kind", [ValueKind.INTEGER, ValueKind.OBJECT, ValueKind.BINARY,
                                  ValueKind.ARRAY, ValueKind.NUMBER, ValueKind.BOOLEAN, ValueKind.NULL])
def test_group5_actual_xss_known_incompatible_input_is_inapplicable(kind):
    contract = validate().contract
    ip = point(kind)
    result = assess(contract, ip, evidence_for(ip))
    assert (result.status, result.reason_code) == ("inapplicable", "input_value_kind_incompatible")


def test_group5_unknown_kind_and_locations_never_infer_aliases():
    contract = validate().contract
    ip = point(ValueKind.UNKNOWN)
    assert assess(contract, ip, evidence_for(ip)).reason_code == "input_value_kind_unknown"
    valid = point()
    for location in ("query", "json", "path", "header", "future", "", "JSON_BODY"):
        ip = replace(valid, location=location)
        result = assess(contract, ip, evidence_for(valid))
        assert (result.status, result.reason_code) == ("unknown", "input_location_unknown")
        assert result.carrier is None


@pytest.mark.parametrize("state", [CapabilityState.PLANNED, CapabilityState.UNSUPPORTED])
def test_group5_recognized_carrier_uses_declared_capability_reason(state):
    contract = validate().contract
    ip = point()
    # Real XSS planned cells have no canonical InjectionPoint location today.
    # Reclassify its canonical JSON cell to exercise the same adapter branch.
    declared = XSSScanner.CONTRACT.capability(Carrier.HEADER)
    assert declared.state is CapabilityState.PLANNED
    caps = tuple(replace(declared, carrier=Carrier.JSON, state=state)
                 if cap.carrier is Carrier.JSON else cap for cap in XSSScanner.CONTRACT.capabilities)
    scanner = replace(XSSScanner.CONTRACT, capabilities=caps)
    result = assess(contract, ip, evidence_for(ip), scanner=scanner)
    assert result.status == "unsupported"
    assert (result.capability_reason, result.capability_task) == (declared.reason, declared.task)


def test_group5_actual_unsupported_scanner_and_missing_capability():
    contract = validate().contract
    ip = point()
    result = assess(contract, ip, evidence_for(ip), scanner=FileUploadScanner.CONTRACT)
    assert result.status == "unsupported"
    assert result.capability_reason == FileUploadScanner.CONTRACT.capability(Carrier.JSON).reason
    scanner = replace(XSSScanner.CONTRACT, capabilities=())
    assert assess(contract, ip, evidence_for(ip), scanner=scanner).status == "unsupported"


@pytest.mark.parametrize("gate_name", ["scope", "protected_input", "session", "controls", "transport"])
@pytest.mark.parametrize("status,expected", [("denied", "unavailable"), ("unknown", "unknown"), ("stale", "unknown")])
def test_group7_every_mandatory_gate_is_all_of(approved_case, gate_name, status, expected):
    contract, authority, ip, evidence = approved_case
    gate = replace(getattr(evidence, gate_name), status=status)
    changed = replace(evidence, **{gate_name: gate})
    result = assess(contract, ip, changed, authority)
    assert result.status == expected
    assert result.reason_code == gate_name + "_evidence_" + expected


@pytest.mark.parametrize("gate_name", ["scope", "protected_input", "session", "controls", "transport"])
@pytest.mark.parametrize("changes", [
    {"context_ref": ""}, {"context_ref": "different"}, {"evaluated_revision": None},
    {"current_revision": None}, {"evaluated_revision": 2}, {"current_revision": 2},
])
def test_group7_gate_identity_freshness_and_absent_facts_are_unknown(approved_case, gate_name, changes):
    contract, authority, ip, evidence = approved_case
    changed = replace(evidence, **{gate_name: replace(getattr(evidence, gate_name), **changes)})
    assert assess(contract, ip, changed, authority).status == "unknown"


@pytest.mark.parametrize("changes", [
    {"point_ref": ""}, {"point_ref": "different"}, {"operation_id": ""},
    {"operation_id": "operation-two"}, {"carrier": Carrier.FORM},
    {"value_kind": ValueKind.INTEGER}, {"evidence_revision": 2}, {"current_context_revision": 2},
])
def test_group7_input_identity_and_revision_must_match(approved_case, changes):
    contract, authority, ip, evidence = approved_case
    result = assess(contract, ip, replace(evidence, **changes), authority)
    assert result.status == "unknown"


def test_group7_context_binds_protected_field_metadata_and_transport(approved_case):
    contract, authority, ip, evidence = approved_case
    changed_point = replace(ip, form_tokens=("csrf",), form_fields=(("csrf", "hidden"),))
    assert pc.point_reference(changed_point) != evidence.point_ref
    assert assess(contract, changed_point, evidence, authority).status == "unknown"
    # Changing only selected route cannot reuse the gate evaluated for HTTPX.
    changed = replace(evidence, selected_transport=TransportKind.PLAYWRIGHT)
    assert assess(contract, ip, changed, authority).reason_code == "transport_evidence_unknown"


@pytest.mark.parametrize("changes,expected", [
    ({"status": "unknown"}, "unknown"), ({"status": "stale"}, "unknown"),
    ({"status": "missing"}, "unavailable"), ({"status": "mismatch"}, "unavailable"),
    ({"context_ref": "different"}, "unknown"), ({"template_ref": "different"}, "unknown"),
    ({"expected_digest": "b" * 16}, "unknown"), ({"observed_digest": "b" * 16}, "unknown"),
    ({"template_ref": ""}, "unknown"), ({"expected_digest": "", "observed_digest": ""}, "unknown"),
])
def test_group7_template_positive_identity_and_digest_are_required(approved_case, changes, expected):
    contract, authority, ip, evidence = approved_case
    changed = replace(evidence, template=replace(evidence.template, **changes))
    assert assess(contract, ip, changed, authority).status == expected


def test_group7_no_template_identity_cannot_pass_for_json(approved_case):
    contract, authority, ip, _ = approved_case
    ip = replace(ip, template_id="", template_digest="")
    assert assess(contract, ip, evidence_for(ip), authority).reason_code == "template_identity_missing"


@pytest.mark.parametrize("field", [field.name for field in fields(pc.ApplicabilityEvidence)])
def test_group2_evidence_fields_cannot_be_omitted(field):
    raw = json_evidence(evidence_for(point()))
    raw.pop(field)
    with pytest.raises(pc.ContractError, match="missing_fields"):
        pc.parse_applicability_evidence(raw)


@pytest.mark.parametrize("field", [field.name for field in fields(pc.GateEvidence)])
def test_group2_nested_gate_fields_cannot_be_omitted(field):
    raw = json_evidence(evidence_for(point()))
    raw["scope"].pop(field)
    with pytest.raises(pc.ContractError, match="missing_fields"):
        pc.parse_applicability_evidence(raw)


def json_evidence(evidence):
    """JSON-like fixture: enum conversion is explicit, not parser coercion."""
    raw = asdict(evidence)
    raw["carrier"] = evidence.carrier.value
    raw["value_kind"] = evidence.value_kind.value
    raw["selected_transport"] = evidence.selected_transport.value
    raw["prerequisites"] = [
        {
            "ref": {**fact["ref"], "kind": fact["ref"]["kind"].value},
            "gate": fact["gate"],
        }
        for fact in raw["prerequisites"]
    ]
    return raw


def test_group2_evidence_requires_exact_types_and_no_default_snapshot(approved_case):
    contract, authority, ip, evidence = approved_case
    for bad in (None, {}, True):
        with pytest.raises(pc.ContractError):
            assess(contract, ip, bad, authority)
    with pytest.raises(TypeError):
        pc.assess_applicability(contract, ip, XSSScanner.CONTRACT, authority, new_selection=True)
    for changes in ({"scope": None}, {"evidence_revision": True}, {"current_context_revision": False},
                    {"selected_transport": "httpx"}, {"carrier": "json"}):
        with pytest.raises(pc.ContractError):
            replace(evidence, **changes)
    with pytest.raises(pc.ContractError):
        replace(evidence.scope, evaluated_revision=True)
    with pytest.raises(pc.ContractError):
        replace(evidence.scope, status=True)
    raw = json_evidence(evidence)
    raw["scope"]["raw_session"] = "CANARY_SECRET_SESSION_VALUE"
    with pytest.raises(pc.ContractError) as error:
        pc.parse_applicability_evidence(raw)
    assert "CANARY" not in str(error.value)


def test_group1_nested_evidence_and_prerequisite_inputs_are_copied():
    ip = point()
    base = evidence_for(ip)
    prereq_ref = pc.RegistryRef(pc.RefKind.PREREQUISITE, "fixture.baseline-ready", 1, "a" * 64)
    with_prereq = replace(base, prerequisites=(pc.PrerequisiteEvidence(prereq_ref, base.controls),))
    raw = json_evidence(with_prereq)
    evidence = pc.parse_applicability_evidence(raw)
    raw["scope"]["status"] = "denied"
    raw["template"]["observed_digest"] = "b" * 16
    raw["prerequisites"][0]["ref"]["digest"] = "0" * 64
    raw["prerequisites"][0]["gate"]["status"] = "denied"
    raw["prerequisites"].append({"other": True})
    assert evidence.scope.status == "passed"
    assert evidence.template.observed_digest == "a" * 16
    assert len(evidence.prerequisites) == 1
    assert evidence.prerequisites[0].ref.digest == "a" * 64
    assert evidence.prerequisites[0].gate.status == "passed"
    with pytest.raises(FrozenInstanceError):
        evidence.scope.status = "denied"
    with pytest.raises(FrozenInstanceError):
        evidence.prerequisites[0].gate.status = "denied"


def test_group7_prerequisites_require_approval_and_positive_per_reference_facts(monkeypatch):
    raw = raw_contract()
    raw["applicability"][0]["prerequisite_refs"] = [raw_ref("prerequisite", "fixture.baseline-ready")]
    contract = validate(raw).contract
    authority = install_repository_test_seam(monkeypatch, contract)
    ip = point()
    evidence = evidence_for(ip)
    required = contract.applicability[0].prerequisite_refs[0]
    assert assess(contract, ip, evidence, authority).reason_code == "prerequisite_evidence_missing"
    passed = pc.PrerequisiteEvidence(required, evidence.controls)
    evidence = replace(evidence, prerequisites=[passed])
    assert assess(contract, ip, evidence, authority).status == "applicable"
    for status, expected in (("denied", "unavailable"), ("unknown", "unknown"), ("stale", "unknown")):
        changed = replace(evidence, prerequisites=[replace(passed, gate=replace(passed.gate, status=status))])
        assert assess(contract, ip, changed, authority).status == expected
    wrong_ref = replace(required, version=2)
    changed = replace(evidence, prerequisites=[replace(passed, ref=wrong_ref)])
    assert assess(contract, ip, changed, authority).status == "unknown"
    with pytest.raises(pc.ContractError):
        replace(evidence, prerequisites=[passed, passed])
    # A positively supplied prerequisite cannot override absent semantic approval.
    unapproved = fake_authority(contract)
    assert assess(contract, ip, evidence, unapproved).status == "unknown"


def test_group4_actual_multi_transport_capability_one_row_and_subset(monkeypatch):
    scanner = FileUploadScanner.CONTRACT
    cap = scanner.capability(Carrier.MULTIPART)
    assert cap.transports == frozenset({TransportKind.HTTPX, TransportKind.PLAYWRIGHT})
    raw = raw_contract()
    raw["check_type"] = "file_upload"
    raw["applicability"] = [{"carrier": "multipart", "value_kinds": ["binary", "string"],
                             "permitted_transports": ["httpx", "playwright"], "prerequisite_refs": []}]
    both = validate(raw, scanner=scanner).contract
    assert both.applicability[0].permitted_transports == cap.transports
    raw["applicability"][0]["permitted_transports"] = ["httpx"]
    narrow = validate(raw, scanner=scanner).contract
    assert narrow.applicability[0].permitted_transports < cap.transports
    raw["applicability"][0]["permitted_transports"] = ["dom"]
    with pytest.raises(pc.ContractError, match="exceeds_capability"):
        validate(raw, scanner=scanner)
    # InjectionPoint has no multipart authority yet: never invent an alias.
    ip = replace(point(), location="multipart")
    assert assess(both, ip, evidence_for(point()), scanner=scanner).reason_code == "input_location_unknown"


def test_group4_route_intersection_and_row_alternatives(monkeypatch):
    raw = raw_contract()
    raw["applicability"].append({"carrier": "form", "value_kinds": ["string"],
                                  "permitted_transports": ["playwright"], "prerequisite_refs": []})
    contract = validate(raw).contract
    authority = install_repository_test_seam(monkeypatch, contract)
    json_point = point()
    form_point = InjectionPoint.for_form("https://fixture.invalid/form", "name", method="POST",
                                         operation_id="operation-two", value_kind=ValueKind.STRING)
    assert assess(contract, json_point, evidence_for(json_point), authority).status == "applicable"
    assert assess(contract, form_point, evidence_for(form_point, TransportKind.PLAYWRIGHT), authority).status == "applicable"
    wrong = evidence_for(json_point, TransportKind.PLAYWRIGHT)
    assert assess(contract, json_point, wrong, authority).reason_code == "scanner_transport_unsupported"
    # Adapter fixture using a real multi-transport cell's unchanged transport set.
    multi = FileUploadScanner.CONTRACT.capability(Carrier.MULTIPART)
    scanner = replace(XSSScanner.CONTRACT, capabilities=tuple(
        replace(cap, transports=multi.transports, browser_required=True)
        if cap.carrier is Carrier.JSON else cap for cap in XSSScanner.CONTRACT.capabilities
    ))
    assert assess(contract, json_point, evidence_for(json_point), authority, scanner).status == "applicable"
    assert assess(contract, json_point, wrong, authority, scanner).reason_code == "contract_transport_not_selected"
    query = InjectionPoint.for_url_param("https://fixture.invalid/", "q", operation_id="operation-three",
                                        value_kind=ValueKind.STRING)
    assert assess(contract, query, evidence_for(query, TransportKind.PLAYWRIGHT), authority).reason_code == "contract_carrier_not_selected"


def test_group7_negative_results_and_mismatch_preserve_agent_hypothesis(approved_case):
    contract, authority, ip, evidence = approved_case
    hypotheses = (Hypothesis("xss", HypothesisSource.AGENT, 0.8, "unconfirmed hypothesis"),)
    original = deepcopy(hypotheses)
    cases = [
        assess(contract, ip, evidence, fake_authority(contract)),
        assess(contract, ip, replace(evidence, scope=replace(evidence.scope, status="denied")), authority),
        assess(contract, point(ValueKind.INTEGER), evidence_for(point(ValueKind.INTEGER)), authority),
        assess(contract, ip, evidence, authority, FileUploadScanner.CONTRACT),
    ]
    mismatch = VerificationResult(VerificationState.UNREPRODUCED, note="deterministic mismatch")
    assert not mismatch.confirmed
    assert {result.status for result in cases} == {"unknown", "unavailable", "inapplicable", "unsupported"}
    assert hypotheses == original
    assert hypotheses[0].source is HypothesisSource.AGENT
    assert hypotheses[0].confidence == 0.8


def test_negative_control_detects_evidence_bypass(approved_case, monkeypatch):
    contract, authority, ip, evidence = approved_case
    denied = replace(evidence, scope=replace(evidence.scope, status="denied"))

    def assert_evidence_boundary():
        assert assess(contract, ip, denied, authority).status == "unavailable"

    assert_evidence_boundary()
    monkeypatch.setattr(pc, "_gate_result", lambda *args, **kwargs: None)
    with pytest.raises(AssertionError):
        assert_evidence_boundary()


def test_group3_approved_reference_lifecycle_applies_to_assessment(approved_case, monkeypatch):
    contract, _, ip, evidence = approved_case
    authority = install_repository_test_seam(monkeypatch, contract, status="disabled")
    assert assess(contract, ip, evidence, authority).status == "unavailable"
    assert assess(contract, ip, evidence, authority, new_selection=False).status == "applicable"


def test_group7_canonical_compute_operation_id_works_end_to_end(monkeypatch):
    contract = validate().contract
    authority = install_repository_test_seam(monkeypatch, contract)
    for token in ("", "CreateItem"):
        op_id = compute_operation_id("POST", "https://fixture.invalid/items", token)
        ip = InjectionPoint.for_json_body(
            "POST", "https://fixture.invalid/items", "/name", template_id="template-one",
            template_digest="a" * 16, operation_id=op_id, value_kind=ValueKind.STRING,
        )
        ev = evidence_for(ip)
        assert "https://" not in ev.operation_id
        assert " " not in ev.operation_id
        assert assess(contract, ip, ev, authority).status == "applicable"
        other_op = compute_operation_id("POST", "https://fixture.invalid/other", token)
        mismatched = replace(ev, operation_id=pc.operation_reference(other_op))
        assert assess(contract, ip, mismatched, authority).status == "unknown"
    empty_op_ip = replace(point(), operation_id="")
    assert assess(contract, empty_op_ip, evidence_for(empty_op_ip), authority).status == "unknown"


def test_group4_multi_row_alternative_passes_on_json_only_scanner(monkeypatch):
    raw = raw_contract()
    raw["applicability"].append({
        "carrier": "form",
        "value_kinds": ["string"],
        "permitted_transports": ["playwright"],
        "prerequisite_refs": [],
    })
    contract = validate(raw).contract
    authority = install_repository_test_seam(monkeypatch, contract)
    json_only_scanner = replace(
        XSSScanner.CONTRACT,
        capabilities=tuple(
            cap if cap.carrier is Carrier.JSON
            else replace(cap, state=CapabilityState.UNSUPPORTED, value_kinds=frozenset(), transports=frozenset())
            for cap in XSSScanner.CONTRACT.capabilities
        ),
    )
    ip = point()
    result = assess(contract, ip, evidence_for(ip), authority, scanner=json_only_scanner)
    assert result.status == "applicable"
    assert result.capability_state is CapabilityState.SUPPORTED


def test_group5_malformed_value_kind_falls_back_to_unknown_in_result(approved_case):
    contract, authority, ip, evidence = approved_case
    bad_ip = replace(ip, value_kind="string")
    result = assess(contract, bad_ip, evidence, authority)
    assert result.status == "unknown"
    assert result.value_kind is ValueKind.UNKNOWN
