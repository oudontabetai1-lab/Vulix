"""Pure, non-activating probe descriptions and applicability checks.

Imports are data, never approval authority. The repository-owned reference snapshot
is deliberately empty. Adding semantics, execution, live scope/session checks or
verification is separate work. An applicable result neither sends nor confirms.
Same-process code able to replace this module is outside the import trust boundary.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import MISSING, dataclass, fields
from enum import Enum
import hashlib
import json
import math
import re

from .injection_point import InjectionPoint
from .scanner_contract import (
    CapabilityState, Carrier, ScannerContract, TransportKind, ValueKind,
)
from .verification_model import ProbeKind


MAX_ITEMS = 128
MAX_BYTES = 65536
_SYMBOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SECRET_WORD = re.compile(
    r"(?:^|[_.:-])(?:secret|session|password|token|credential|bearer)(?:$|[_.:-])", re.I
)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_SOURCE = re.compile(r"(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.py#[A-Za-z0-9_.]+\Z")


class ContractError(ValueError):
    """Bounded reason codes only: submitted values never enter diagnostics."""


def _fail(code: str):
    raise ContractError(code)


def _symbol(value, *, empty=False):
    if type(value) is not str:
        _fail("invalid_symbol")
    if empty and value == "":
        return value
    if not _SYMBOL.fullmatch(value):
        _fail("invalid_symbol")
    return value


def _provenance_symbol(value, *, empty=False):
    checked = _symbol(value, empty=empty)
    if checked and _SECRET_WORD.search(checked):
        _fail("non_symbolic_sensitive_context")
    return checked


def _integer(value, *, nullable=False):
    if value is None and nullable:
        return value
    if type(value) is not int or not 1 <= value <= 2147483647:
        _fail("invalid_revision")
    return value


def _digest(value):
    if type(value) is not str or not _DIGEST.fullmatch(value):
        _fail("invalid_digest")
    return value


def _enum(value, enum_type):
    if type(value) is not enum_type:
        _fail("invalid_enum")
    return value


def _sequence(value):
    if type(value) not in (list, tuple) or len(value) > MAX_ITEMS:
        _fail("invalid_sequence")
    return tuple(value)


def _typed_sequence(value, item_type):
    result = _sequence(value)
    if any(type(item) is not item_type for item in result):
        _fail("invalid_nested_type")
    if len(set(result)) != len(result):
        _fail("duplicate_reference")
    return result


def _enumset(value, enum_type):
    if type(value) not in (tuple, list, set, frozenset) or not 0 < len(value) <= MAX_ITEMS:
        _fail("invalid_enum_set")
    result = tuple(_enum(item, enum_type) for item in value)
    if len(set(result)) != len(result):
        _fail("duplicate_enum")
    return frozenset(result)


def _json_copy(raw):
    """Bound work before parsing; reject cycles, aliases to objects and non-JSON."""
    active = set()
    remaining = 4096

    def walk(value, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 16:
            _fail("structure_limit")
        kind = type(value)
        if kind is str:
            if len(value) > 2048:
                _fail("string_limit")
            return value
        if value is None or kind is bool:
            return value
        if kind is int:
            if abs(value) > 2147483647:
                _fail("number_limit")
            return value
        if kind is float:
            if not math.isfinite(value):
                _fail("non_finite_number")
            return value
        if kind not in (dict, list, tuple):
            _fail("non_json_value")
        if id(value) in active:
            _fail("cyclic_structure")
        if len(value) > MAX_ITEMS:
            _fail("collection_limit")
        active.add(id(value))
        try:
            if kind is dict:
                if any(type(key) is not str for key in value):
                    _fail("invalid_key")
                return {walk(key, depth + 1): walk(item, depth + 1)
                        for key, item in value.items()}
            return [walk(item, depth + 1) for item in value]
        finally:
            active.remove(id(value))

    result = walk(raw, 0)
    _json_bytes(result)
    return result


def _json_bytes(value):
    try:
        data = json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        _fail("invalid_json")
    if len(data) > MAX_BYTES:
        _fail("byte_limit")
    return data


def _record(raw, cls):
    if type(raw) is not dict:
        _fail("expected_record")
    declared = fields(cls)
    allowed = {field.name for field in declared}
    required = {field.name for field in declared
                if field.default is MISSING and field.default_factory is MISSING}
    if set(raw) - allowed:
        _fail("unknown_keys")
    if required - set(raw):
        _fail("missing_fields")
    return dict(raw)


class RefKind(str, Enum):
    INTENT = "intent"
    ACTION = "action"
    TRIGGER = "trigger"
    EFFECT = "effect"
    OBSERVER = "observer"
    ORACLE = "oracle"
    CONTROL = "control"
    PREREQUISITE = "prerequisite"


@dataclass(frozen=True)
class RegistryRef:
    kind: RefKind
    ref_id: str
    version: int
    digest: str

    def __post_init__(self):
        _enum(self.kind, RefKind)
        _symbol(self.ref_id)
        _integer(self.version)
        _digest(self.digest)


# Approval uses the same pinned identity, never a second ref vocabulary.
ApprovedRef = RegistryRef


def _ref(raw):
    values = _record(raw, RegistryRef)
    try:
        values["kind"] = RefKind(values["kind"])
    except (ValueError, TypeError):
        _fail("unknown_ref_kind")
    return RegistryRef(**values)


@dataclass(frozen=True)
class UntrustedImportedRefs:
    refs: tuple[RegistryRef, ...]

    def __post_init__(self):
        object.__setattr__(self, "refs", _typed_sequence(self.refs, RegistryRef))


def parse_imported_refs(raw: Mapping[str, object]) -> UntrustedImportedRefs:
    values = _record(_json_copy(raw), UntrustedImportedRefs)
    return UntrustedImportedRefs(tuple(_ref(item) for item in _sequence(values["refs"])))


@dataclass(frozen=True)
class TrustedReferenceSnapshot:
    """Repository adapter data; constructing a copy does not grant authority."""

    authority_id: str
    registry_revision: int
    approved_refs: tuple[ApprovedRef, ...]
    lifecycle: tuple[tuple[RefKind, str, int, str], ...]

    def __post_init__(self):
        _symbol(self.authority_id)
        _integer(self.registry_revision)
        refs = _typed_sequence(self.approved_refs, RegistryRef)
        keys = {(ref.kind, ref.ref_id, ref.version) for ref in refs}
        if len(keys) != len(refs):
            _fail("duplicate_reference_version")
        rows = tuple(_sequence(row) for row in _sequence(self.lifecycle))
        seen = set()
        for row in rows:
            if len(row) != 4:
                _fail("invalid_lifecycle")
            kind, ref_id, version, status = row
            _enum(kind, RefKind)
            _symbol(ref_id)
            _integer(version)
            if type(status) is not str or status not in ("active", "deprecated", "disabled"):
                _fail("invalid_lifecycle")
            key = (kind, ref_id, version)
            if key in seen:
                _fail("duplicate_lifecycle")
            seen.add(key)
        if seen != keys:
            _fail("lifecycle_identity_mismatch")
        object.__setattr__(self, "approved_refs", refs)
        object.__setattr__(self, "lifecycle", rows)


# Immutable and empty until semantics receive separate repository review.
_PRODUCTION_AUTHORITY = TrustedReferenceSnapshot("repository.probe-references", 1, (), ())


def production_reference_snapshot() -> TrustedReferenceSnapshot:
    return _PRODUCTION_AUTHORITY


@dataclass(frozen=True)
class RefLookup:
    status: str
    reason_code: str


def lookup_approved_ref(ref: RegistryRef, snapshot: TrustedReferenceSnapshot,
                        *, new_selection: bool) -> RefLookup:
    if type(ref) is not RegistryRef or type(snapshot) is not TrustedReferenceSnapshot:
        _fail("invalid_reference_lookup")
    if type(new_selection) is not bool:
        _fail("invalid_selection_flag")
    if snapshot is not production_reference_snapshot():
        return RefLookup("unknown", "untrusted_authority")
    if ref not in snapshot.approved_refs:
        return RefLookup("unknown", "reference_not_approved")
    lifecycle = next(row[3] for row in snapshot.lifecycle
                     if row[:3] == (ref.kind, ref.ref_id, ref.version))
    if new_selection and lifecycle != "active":
        return RefLookup("unavailable", "reference_" + lifecycle)
    return RefLookup("resolved", "reference_resolved")


@dataclass(frozen=True)
class ContractRef:
    contract_id: str
    version: int
    digest: str

    def __post_init__(self):
        _symbol(self.contract_id)
        _integer(self.version)
        _digest(self.digest)


@dataclass(frozen=True)
class ContractProvenance:
    source_kind: str
    source_ref: str
    source_version: str = ""
    license_ref: str = ""

    def __post_init__(self):
        if type(self.source_kind) is not str or self.source_kind not in (
            "builtin", "scanner", "curated", "user"
        ):
            _fail("invalid_source_kind")
        if type(self.source_ref) is not str or len(self.source_ref) > 256:
            _fail("invalid_source_ref")
        # Validated repository code locators (<path>.py#<Class>.<method>) are safe;
        # other provenance identifiers must be non-sensitive symbols (never URLs or secrets).
        if not _SOURCE.fullmatch(self.source_ref):
            _provenance_symbol(self.source_ref)
        _provenance_symbol(self.source_version, empty=True)
        _provenance_symbol(self.license_ref, empty=True)


@dataclass(frozen=True)
class ApplicabilityRow:
    carrier: Carrier
    value_kinds: frozenset[ValueKind]
    permitted_transports: frozenset[TransportKind]
    prerequisite_refs: tuple[RegistryRef, ...]

    def __post_init__(self):
        _enum(self.carrier, Carrier)
        kinds = _enumset(self.value_kinds, ValueKind)
        if ValueKind.UNKNOWN in kinds:
            _fail("unknown_value_kind_not_applicable")
        object.__setattr__(self, "value_kinds", kinds)
        object.__setattr__(self, "permitted_transports",
                           _enumset(self.permitted_transports, TransportKind))
        refs = _typed_sequence(self.prerequisite_refs, RegistryRef)
        if any(ref.kind is not RefKind.PREREQUISITE for ref in refs):
            _fail("reference_role_mismatch")
        object.__setattr__(self, "prerequisite_refs", refs)


@dataclass(frozen=True)
class ProbeContract:
    schema_version: int
    contract_id: str
    version: int
    check_type: str
    intent_ref: RegistryRef
    purpose: ProbeKind
    action_ref: RegistryRef
    trigger_ref: RegistryRef
    expected_effect_ref: RegistryRef
    observer_ref: RegistryRef
    oracle_ref: RegistryRef
    control_refs: tuple[RegistryRef, ...]
    applicability: tuple[ApplicabilityRow, ...]
    provenance: ContractProvenance
    decision_rule_version: str
    restored_from: ContractRef | None = None

    def __post_init__(self):
        _integer(self.schema_version)
        if self.schema_version != 1:
            _fail("unsupported_schema_version")
        _symbol(self.contract_id)
        _integer(self.version)
        _symbol(self.check_type)
        _enum(self.purpose, ProbeKind)
        for name, kind in _ROLE_FIELDS:
            ref = getattr(self, name)
            if type(ref) is not RegistryRef or ref.kind is not kind:
                _fail("reference_role_mismatch")
        controls = _typed_sequence(self.control_refs, RegistryRef)
        if not controls or any(ref.kind is not RefKind.CONTROL for ref in controls):
            _fail("control_reference_required")
        rows = _typed_sequence(self.applicability, ApplicabilityRow)
        if not rows or len({row.carrier for row in rows}) != len(rows):
            _fail("duplicate_or_missing_carrier")
        if type(self.provenance) is not ContractProvenance:
            _fail("invalid_provenance")
        _symbol(self.decision_rule_version)
        if self.restored_from is not None:
            if type(self.restored_from) is not ContractRef:
                _fail("invalid_restore_reference")
            if (self.restored_from.contract_id != self.contract_id
                    or self.restored_from.version >= self.version):
                _fail("restore_requires_new_version")
        object.__setattr__(self, "control_refs", controls)
        object.__setattr__(self, "applicability", rows)


_ROLE_FIELDS = (
    ("intent_ref", RefKind.INTENT), ("action_ref", RefKind.ACTION),
    ("trigger_ref", RefKind.TRIGGER), ("expected_effect_ref", RefKind.EFFECT),
    ("observer_ref", RefKind.OBSERVER), ("oracle_ref", RefKind.ORACLE),
)


def _wire(value):
    if isinstance(value, Enum):
        return value.value
    if type(value) in (tuple, list):
        return [_wire(item) for item in value]
    if type(value) is frozenset:
        return sorted(_wire(item) for item in value)
    if hasattr(value, "__dataclass_fields__"):
        return {field.name: _wire(getattr(value, field.name)) for field in fields(value)}
    return value


def canonical_contract_bytes(contract: ProbeContract) -> bytes:
    if type(contract) is not ProbeContract:
        _fail("invalid_contract")
    return _json_bytes(_wire(contract))


def contract_ref(contract: ProbeContract) -> ContractRef:
    return ContractRef(contract.contract_id, contract.version,
                       hashlib.sha256(canonical_contract_bytes(contract)).hexdigest())


def _references(contract):
    return tuple(getattr(contract, name) for name, _ in _ROLE_FIELDS) + contract.control_refs + tuple(
        ref for row in contract.applicability for ref in row.prerequisite_refs
    )


def _row_within_capability(row: ApplicabilityRow, cap) -> str | None:
    if cap is None or cap.state is not CapabilityState.SUPPORTED:
        return "capability_not_supported"
    if not row.permitted_transports <= cap.transports:
        return "transport_exceeds_capability"
    if not row.value_kinds <= cap.value_kinds:
        return "value_kinds_exceed_capability"
    return None


def _ceiling(contract, scanner):
    if type(scanner) is not ScannerContract:
        _fail("invalid_scanner_contract")
    for row in contract.applicability:
        reason = _row_within_capability(row, scanner.capability(row.carrier))
        if reason:
            _fail(reason)


@dataclass(frozen=True)
class ContractValidation:
    contract: ProbeContract
    status: str
    reason_code: str


def validate_contract(raw: Mapping[str, object], approved: TrustedReferenceSnapshot,
                      *, scanner: ScannerContract) -> ContractValidation:
    """Validate structure and the capability ceiling, retaining unapproved data."""
    values = _record(_json_copy(raw), ProbeContract)
    for name, _ in _ROLE_FIELDS:
        values[name] = _ref(values[name])
    values["control_refs"] = tuple(_ref(item) for item in _sequence(values["control_refs"]))
    rows = []
    for item in _sequence(values["applicability"]):
        row = _record(item, ApplicabilityRow)
        try:
            row["carrier"] = Carrier(row["carrier"])
            row["value_kinds"] = [ValueKind(v) for v in _sequence(row["value_kinds"])]
            row["permitted_transports"] = [TransportKind(t) for t in _sequence(row["permitted_transports"])]
        except (TypeError, ValueError):
            _fail("unknown_applicability_enum")
        row["prerequisite_refs"] = tuple(_ref(ref) for ref in _sequence(row["prerequisite_refs"]))
        rows.append(ApplicabilityRow(**row))
    values["applicability"] = tuple(rows)
    values["provenance"] = ContractProvenance(**_record(values["provenance"], ContractProvenance))
    if values.get("restored_from") is not None:
        values["restored_from"] = ContractRef(**_record(values["restored_from"], ContractRef))
    try:
        values["purpose"] = ProbeKind(values["purpose"])
    except (TypeError, ValueError):
        _fail("unknown_probe_kind")
    contract = ProbeContract(**values)
    canonical_contract_bytes(contract)
    _ceiling(contract, scanner)
    for ref in _references(contract):
        lookup = lookup_approved_ref(ref, approved, new_selection=True)
        if lookup.status != "resolved":
            return ContractValidation(contract, lookup.status, lookup.reason_code)
    return ContractValidation(contract, "valid", "references_resolved")


@dataclass(frozen=True)
class ContractRecord:
    contract: ProbeContract
    status: str

    def __post_init__(self):
        canonical_contract_bytes(self.contract)
        if type(self.status) is not str or self.status not in ("active", "deprecated", "disabled"):
            _fail("invalid_lifecycle")


@dataclass(frozen=True)
class ContractRegistry:
    """Immutable description store. Membership is not semantic approval."""

    records: tuple[ContractRecord, ...]

    def __post_init__(self):
        records = _typed_sequence(self.records, ContractRecord)
        keys = {(record.contract.contract_id, record.contract.version) for record in records}
        if len(keys) != len(records):
            _fail("duplicate_contract_version")
        object.__setattr__(self, "records", records)


@dataclass(frozen=True)
class ContractLookup:
    status: str
    reason_code: str
    contract: ProbeContract | None


def resolve_contract(ref: ContractRef, registry: ContractRegistry,
                     *, new_selection: bool) -> ContractLookup:
    if type(ref) is not ContractRef or type(registry) is not ContractRegistry:
        _fail("invalid_contract_lookup")
    if type(new_selection) is not bool:
        _fail("invalid_selection_flag")
    for record in registry.records:
        if (record.contract.contract_id, record.contract.version) == (ref.contract_id, ref.version):
            if contract_ref(record.contract) != ref:
                return ContractLookup("unknown", "contract_digest_mismatch", None)
            if new_selection and record.status != "active":
                return ContractLookup("unavailable", "contract_" + record.status, None)
            return ContractLookup("resolved", "contract_resolved", record.contract)
    return ContractLookup("unknown", "contract_not_found", None)


@dataclass(frozen=True)
class GateEvidence:
    status: str
    reason_code: str
    context_ref: str
    evaluated_revision: int | None
    current_revision: int | None

    def __post_init__(self):
        if type(self.status) is not str or self.status not in ("passed", "denied", "unknown", "stale"):
            _fail("invalid_gate_status")
        _symbol(self.reason_code)
        _symbol(self.context_ref, empty=True)
        _integer(self.evaluated_revision, nullable=True)
        _integer(self.current_revision, nullable=True)


@dataclass(frozen=True)
class TemplateEvidence:
    status: str
    template_ref: str
    expected_digest: str
    observed_digest: str
    context_ref: str

    def __post_init__(self):
        if type(self.status) is not str or self.status not in (
            "resolved", "missing", "mismatch", "unknown", "stale"
        ):
            _fail("invalid_template_status")
        _symbol(self.template_ref, empty=True)
        _symbol(self.context_ref, empty=True)
        for digest in (self.expected_digest, self.observed_digest):
            if type(digest) is not str or (digest and not re.fullmatch(r"[0-9a-f]{16}|[0-9a-f]{64}", digest)):
                _fail("invalid_template_digest")


@dataclass(frozen=True)
class PrerequisiteEvidence:
    ref: RegistryRef
    gate: GateEvidence

    def __post_init__(self):
        if type(self.ref) is not RegistryRef or self.ref.kind is not RefKind.PREREQUISITE:
            _fail("invalid_prerequisite_reference")
        if type(self.gate) is not GateEvidence:
            _fail("invalid_gate_evidence")


@dataclass(frozen=True)
class ApplicabilityEvidence:
    evidence_revision: int
    point_ref: str
    operation_id: str
    carrier: Carrier
    value_kind: ValueKind
    scope: GateEvidence
    protected_input: GateEvidence
    session: GateEvidence
    template: TemplateEvidence
    controls: GateEvidence
    selected_transport: TransportKind
    transport: GateEvidence
    current_context_revision: int
    # Explicit per-reference facts prevent an approved prerequisite implying pass.
    prerequisites: tuple[PrerequisiteEvidence, ...]

    def __post_init__(self):
        _integer(self.evidence_revision)
        _symbol(self.point_ref, empty=True)
        _symbol(self.operation_id, empty=True)
        _enum(self.carrier, Carrier)
        _enum(self.value_kind, ValueKind)
        _enum(self.selected_transport, TransportKind)
        _integer(self.current_context_revision)
        for name in _GATES:
            if type(getattr(self, name)) is not GateEvidence:
                _fail("invalid_gate_evidence")
        if type(self.template) is not TemplateEvidence:
            _fail("invalid_template_evidence")
        facts = _typed_sequence(self.prerequisites, PrerequisiteEvidence)
        if len({fact.ref for fact in facts}) != len(facts):
            _fail("duplicate_prerequisite_evidence")
        object.__setattr__(self, "prerequisites", facts)


_GATES = ("scope", "protected_input", "session", "controls", "transport")


def parse_applicability_evidence(raw: Mapping[str, object]) -> ApplicabilityEvidence:
    values = _record(_json_copy(raw), ApplicabilityEvidence)
    for name in _GATES:
        values[name] = GateEvidence(**_record(values[name], GateEvidence))
    values["template"] = TemplateEvidence(**_record(values["template"], TemplateEvidence))
    facts = []
    for item in _sequence(values["prerequisites"]):
        fact = _record(item, PrerequisiteEvidence)
        facts.append(PrerequisiteEvidence(_ref(fact["ref"]), GateEvidence(**_record(fact["gate"], GateEvidence))))
    values["prerequisites"] = tuple(facts)
    try:
        values["carrier"] = Carrier(values["carrier"])
        values["value_kind"] = ValueKind(values["value_kind"])
        values["selected_transport"] = TransportKind(values["selected_transport"])
    except (ValueError, TypeError):
        _fail("unknown_evidence_enum")
    return ApplicabilityEvidence(**values)


def point_reference(point: InjectionPoint) -> str:
    """Opaque context identity, not a serialization of request/session material."""
    if type(point) is not InjectionPoint:
        _fail("invalid_injection_point")
    return hashlib.sha256(_json_bytes(_json_copy(_wire(point)))).hexdigest()


def operation_reference(operation_id: str) -> str:
    """Opaque operation identity, never leaking raw route or operation tokens."""
    if type(operation_id) is not str or not operation_id or len(operation_id) > 2048:
        _fail("invalid_operation_id")
    return hashlib.sha256(_json_bytes(operation_id)).hexdigest()


def transport_reference(point_ref: str, transport: TransportKind) -> str:
    """Bind the transport gate's context to both the point and selected route."""
    _digest(point_ref)
    _enum(transport, TransportKind)
    return hashlib.sha256(_json_bytes((point_ref, transport.value))).hexdigest()


@dataclass(frozen=True)
class ApplicabilityResult:
    status: str
    reason_code: str
    contract_ref: ContractRef
    carrier: Carrier | None
    value_kind: ValueKind
    capability_state: CapabilityState | None
    transport: TransportKind | None
    capability_reason: str = ""
    capability_task: str = ""


def _gate_result(gate, evidence, *, context_ref=None):
    if (not gate.context_ref or gate.context_ref != (context_ref or evidence.point_ref)
            or gate.evaluated_revision != evidence.current_context_revision
            or gate.current_revision != evidence.current_context_revision
            or gate.status in ("unknown", "stale")):
        return "unknown"
    return "unavailable" if gate.status == "denied" else None


def assess_applicability(contract: ProbeContract, point: InjectionPoint,
                         scanner: ScannerContract, approved: TrustedReferenceSnapshot,
                         evidence: ApplicabilityEvidence, *, new_selection: bool) -> ApplicabilityResult:
    """Check caller facts only; never authenticate facts, act or verify a finding."""
    if type(contract) is not ProbeContract or type(point) is not InjectionPoint:
        _fail("invalid_applicability_input")
    if type(scanner) is not ScannerContract or type(evidence) is not ApplicabilityEvidence:
        _fail("invalid_applicability_input")
    if type(approved) is not TrustedReferenceSnapshot or type(new_selection) is not bool:
        _fail("invalid_applicability_input")
    ref = contract_ref(contract)
    carrier = None
    cap = None
    safe_value_kind = point.value_kind if type(point.value_kind) is ValueKind else ValueKind.UNKNOWN

    def result(status, reason):
        return ApplicabilityResult(status, reason, ref, carrier, safe_value_kind,
                                   cap.state if cap else None, evidence.selected_transport,
                                   cap.reason if cap else "", cap.task if cap else "")

    try:
        carrier = point.carrier
    except (ValueError, KeyError, TypeError):
        return result("unknown", "input_location_unknown")
    cap = scanner.capability(carrier)
    expected_operation_ref = (
        operation_reference(point.operation_id)
        if type(point.operation_id) is str and 0 < len(point.operation_id) <= 2048
        else ""
    )
    if (type(point.value_kind) is not ValueKind
            or not evidence.point_ref or evidence.point_ref != point_reference(point)
            or not evidence.operation_id or not expected_operation_ref
            or evidence.operation_id != expected_operation_ref
            or evidence.carrier is not carrier or evidence.value_kind is not point.value_kind
            or evidence.evidence_revision != evidence.current_context_revision):
        return result("unknown", "evidence_identity_or_revision_mismatch")
    for name in _GATES:
        context = (transport_reference(evidence.point_ref, evidence.selected_transport)
                   if name == "transport" else evidence.point_ref)
        disposition = _gate_result(getattr(evidence, name), evidence, context_ref=context)
        if disposition:
            return result(disposition, name + "_evidence_" + disposition)
    template = evidence.template
    if template.context_ref != evidence.point_ref or template.status in ("unknown", "stale"):
        return result("unknown", "template_evidence_unknown")
    if template.status in ("missing", "mismatch"):
        return result("unavailable", "template_" + template.status)
    if (template.template_ref != point.template_id
            or template.expected_digest != point.template_digest
            or template.observed_digest != template.expected_digest):
        return result("unknown", "template_identity_or_digest_mismatch")
    if carrier in (Carrier.JSON, Carrier.XML) and (not point.template_id or not point.template_digest):
        return result("unknown", "template_identity_missing")
    if cap is None or cap.state is not CapabilityState.SUPPORTED:
        return result("unsupported", "scanner_capability_unsupported")
    if point.value_kind is ValueKind.UNKNOWN:
        return result("unknown", "input_value_kind_unknown")
    row = next((row for row in contract.applicability if row.carrier is carrier), None)
    if row is None:
        return result("inapplicable", "contract_carrier_not_selected")
    if point.value_kind not in cap.value_kinds or point.value_kind not in row.value_kinds:
        return result("inapplicable", "input_value_kind_incompatible")
    if evidence.selected_transport not in cap.transports:
        return result("unsupported", "scanner_transport_unsupported")
    if evidence.selected_transport not in row.permitted_transports:
        return result("inapplicable", "contract_transport_not_selected")
    # Recheck matched row only: replacing scanner data cannot widen the matched row,
    # while unrelated alternative carrier rows do not block a supported carrier.
    if _row_within_capability(row, cap) is not None:
        return result("unsupported", "contract_exceeds_scanner_capability")
    facts = {fact.ref: fact.gate for fact in evidence.prerequisites}
    for required in row.prerequisite_refs:
        gate = facts.get(required)
        if gate is None:
            return result("unknown", "prerequisite_evidence_missing")
        disposition = _gate_result(gate, evidence)
        if disposition:
            return result(disposition, "prerequisite_evidence_" + disposition)
    for semantic_ref in _references(contract):
        lookup = lookup_approved_ref(semantic_ref, approved, new_selection=new_selection)
        if lookup.status != "resolved":
            return result(lookup.status, lookup.reason_code)
    return result("applicable", "caller_facts_match_non_activating")
