"""Deterministic unit and ground-truth fixture tests for wscan.authorization_engine."""
from __future__ import annotations

import copy
import json
import math
from dataclasses import replace
import pytest

from wscan.authorization_engine import (
    ActorRelationship,
    AuthState,
    AuthorizationEngine,
    AuthorizationEngineValidationError,
    AuthorizationEvaluationRequest,
    AuthorizationMatrix,
    AuthorizationVerdict,
    ExpectedDecision,
    IdentityContext,
    OperationDescriptor,
    PolicyRule,
    PreconditionState,
    REDACTED,
    ResponseObservation,
    TokenValidity,
    TypePreservingIdSwapper,
    WriteSafetyPolicy,
    build_finding_payloads,
    dedup_key_for_result,
    extract_operation_from_graphql_observation,
    extract_operation_from_http_observation,
    extract_operation_from_openapi_item,
    is_write_permitted,
    plan_bopla_mutations,
)


# ---------------------------------------------------------------------------
# Ground-Truth Fixture Helpers
# ---------------------------------------------------------------------------


def _owner_alice() -> IdentityContext:
    return IdentityContext(
        identity_id="user-alice",
        role="customer",
        tenant_id="tenant-a",
        owner_markers=("alice@example.test", "acct-alice-001"),
        known_secrets=("tok_alice_secret_999", "sess_alice_xyz"),
    )


def _same_role_bob() -> IdentityContext:
    return IdentityContext(
        identity_id="user-bob",
        role="customer",
        tenant_id="tenant-a",
        owner_markers=("bob@example.test", "acct-bob-002"),
        known_secrets=("tok_bob_secret_888",),
    )


def _cross_tenant_carol() -> IdentityContext:
    return IdentityContext(
        identity_id="user-carol",
        role="customer",
        tenant_id="tenant-b",
        owner_markers=("carol@other.test", "acct-carol-003"),
        known_secrets=("tok_carol_secret_777",),
    )


def _unauth_actor() -> IdentityContext:
    return IdentityContext(
        identity_id="anonymous",
        role="unauth",
        tenant_id="public",
        is_authenticated=False,
    )


def _control_ok(body: str, obj_id: str, owner_marker: str = "alice@example.test") -> ResponseObservation:
    return ResponseObservation(
        status_code=200,
        headers={"Content-Type": "application/json"},
        body=body,
        observed_object_ids=(obj_id,),
        observed_owner_markers=(owner_marker,),
    )


# ---------------------------------------------------------------------------
# 1. Ground-Truth Matrix: 100% Recall & 0% False Positives Across Categories
# ---------------------------------------------------------------------------


def test_ground_truth_matrix_bola_bfla_bopla_unauth_forced_browsing_graphql() -> None:
    alice = _owner_alice()
    bob = _same_role_bob()
    carol = _cross_tenant_carol()
    unauth = _unauth_actor()

    # Non-admin normal API path for BOLA
    order_op = extract_operation_from_openapi_item(
        method="GET",
        path_template="/api/v1/orders/{order_id}",
        parameters=[{"in": "path", "name": "order_id", "example": 1001}],
    )
    # Vertical BFLA operation
    billing_op = extract_operation_from_http_observation(
        method="GET",
        url="https://app.example.test/api/v1/billing/invoices/500",
        source="crawl",
    )
    # BOPLA profile endpoint (allowed for customer, but admin fields must not leak)
    profile_op = extract_operation_from_openapi_item(
        method="GET",
        path_template="/api/v1/profile/{user_id}",
    )
    # Forced browsing discovered hidden resource
    hidden_op = extract_operation_from_http_observation(
        method="GET",
        url="https://app.example.test/internal/exports/9001",
        source="forced_browsing",
    )
    # GraphQL operation without introspection
    gql_op = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query="query GetOrder($id: ID!) { order(id: $id) { id total ownerEmail } }",
        variables={"id": "ord-777"},
    )

    matrix = AuthorizationMatrix([
        PolicyRule(order_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
        PolicyRule(order_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.CROSS_TENANT),
        PolicyRule(order_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.UNAUTH),
        PolicyRule(billing_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.LOWER_ROLE),
        PolicyRule(
            profile_op.operation_key(),
            ExpectedDecision.ALLOW,
            role="customer",
            allowed_properties=("id", "email", "display_name"),
            sensitive_properties=("internal_flags", "ssn_last4"),
        ),
        PolicyRule(hidden_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.UNAUTH),
        PolicyRule(gql_op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)

    # Vulnerable cases (must all be detected)
    vuln_requests = [
        # 1. Horizontal BOLA on normal non-admin path
        AuthorizationEvaluationRequest(
            operation=order_op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            control_observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            owner_identity=alice,
        ),
        # 2. Cross-tenant BOLA
        AuthorizationEvaluationRequest(
            operation=order_op,
            actor=carol,
            relationship=ActorRelationship.CROSS_TENANT,
            target_resource_id="1001",
            observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            control_observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            owner_identity=alice,
        ),
        # 3. Unauthenticated access
        AuthorizationEvaluationRequest(
            operation=order_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="1001",
            observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            control_observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            owner_identity=alice,
        ),
        # 4. Vertical BFLA
        AuthorizationEvaluationRequest(
            operation=billing_op,
            actor=bob,
            relationship=ActorRelationship.LOWER_ROLE,
            target_resource_id="500",
            observation=_control_ok('{"invoice_id":"500","owner":"alice@example.test"}', "500"),
            control_observation=_control_ok('{"invoice_id":"500","owner":"alice@example.test"}', "500"),
            owner_identity=alice,
        ),
        # 5. BOPLA excessive property exposure
        AuthorizationEvaluationRequest(
            operation=profile_op,
            actor=bob,
            relationship=ActorRelationship.OWNER,
            target_resource_id="user-bob",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"id":"user-bob","email":"bob@example.test","internal_flags":true}',
                json_payload={"id": "user-bob", "email": "bob@example.test", "internal_flags": True},
            ),
            control_observation=_control_ok('{"id":"user-bob"}', "user-bob", "bob@example.test"),
            owner_identity=bob,
        ),
        # 6. Forced browsing on real hidden resource
        AuthorizationEvaluationRequest(
            operation=hidden_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="9001",
            observation=_control_ok('{"export_id":"9001","owner":"alice@example.test"}', "9001"),
            control_observation=_control_ok('{"export_id":"9001","owner":"alice@example.test"}', "9001"),
            owner_identity=alice,
        ),
        # 7. GraphQL resolver/variable differential without introspection
        AuthorizationEvaluationRequest(
            operation=gql_op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="ord-777",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"data":{"order":{"id":"ord-777","ownerEmail":"alice@example.test"}}}',
                graphql_field_responses={"order": {"id": "ord-777", "ownerEmail": "alice@example.test"}},
                observed_object_ids=("ord-777",),
                observed_owner_markers=("alice@example.test",),
            ),
            control_observation=_control_ok('{"data":{"order":{"id":"ord-777"}}}', "ord-777"),
            owner_identity=alice,
        ),
    ]

    expected_verdicts = [
        AuthorizationVerdict.VULNERABLE_BOLA,
        AuthorizationVerdict.VULNERABLE_BOLA,
        AuthorizationVerdict.VULNERABLE_UNAUTH,
        AuthorizationVerdict.VULNERABLE_BFLA,
        AuthorizationVerdict.VULNERABLE_BOPLA,
        AuthorizationVerdict.VULNERABLE_FORCED_BROWSING,
        AuthorizationVerdict.VULNERABLE_BOLA,
    ]
    batch = engine.evaluate_batch(vuln_requests)
    assert len(batch.results) == len(vuln_requests)
    assert len(batch.findings) == len(vuln_requests)  # 100% recall, no first-hit stop
    assert [r.verdict for r in batch.results] == expected_verdicts

    # Safe twins (must yield 0 false positives)
    unknown_op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/public/catalog/{id}")
    safe_requests = [
        # Properly denied 403
        AuthorizationEvaluationRequest(
            operation=order_op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(status_code=403, denial_reason="authorization_denied"),
            control_observation=_control_ok('{"order_id":"1001"}', "1001"),
            owner_identity=alice,
        ),
        # HTTP 200 SPA shell on forced browsing
        AuthorizationEvaluationRequest(
            operation=hidden_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="9001",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "text/html"},
                body='<!doctype html><html><body><div id="root"></div></body></html>',
            ),
            control_observation=_control_ok('{"export_id":"9001"}', "9001"),
            owner_identity=alice,
        ),
        # HTTP 200 login page
        AuthorizationEvaluationRequest(
            operation=hidden_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="9001",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "text/html"},
                body='<html><form><input type="password" name="pw">Please Sign In</form></html>',
            ),
            control_observation=_control_ok('{"export_id":"9001"}', "9001"),
            owner_identity=alice,
        ),
        # HTTP 200 soft-404
        AuthorizationEvaluationRequest(
            operation=hidden_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="9001",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"message":"Resource not found"}',
            ),
            control_observation=_control_ok('{"export_id":"9001"}', "9001"),
            owner_identity=alice,
        ),
        # HTTP 200 similar length without owner/object/state proof
        AuthorizationEvaluationRequest(
            operation=order_op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"status":"ok","items":[]}',
            ),
            control_observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            owner_identity=alice,
        ),
        # UNKNOWN expected policy
        AuthorizationEvaluationRequest(
            operation=unknown_op,
            actor=unauth,
            relationship=ActorRelationship.UNAUTH,
            target_resource_id="42",
            observation=_control_ok('{"id":"42","owner":"alice@example.test"}', "42"),
            control_observation=_control_ok('{"id":"42"}', "42"),
            owner_identity=alice,
        ),
        # BOPLA clean response (only allowed fields)
        AuthorizationEvaluationRequest(
            operation=profile_op,
            actor=bob,
            relationship=ActorRelationship.OWNER,
            target_resource_id="user-bob",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "application/json"},
                body='{"id":"user-bob","email":"bob@example.test"}',
                json_payload={"id": "user-bob", "email": "bob@example.test"},
            ),
            control_observation=_control_ok('{"id":"user-bob"}', "user-bob", "bob@example.test"),
            owner_identity=bob,
        ),
    ]
    safe_batch = engine.evaluate_batch(safe_requests)
    assert len(safe_batch.findings) == 0  # 0% false positives
    assert safe_batch.results[0].verdict == AuthorizationVerdict.DENIED_CONFIRMED
    assert safe_batch.results[1].verdict == AuthorizationVerdict.INCONCLUSIVE_SOFT_404_OR_SHELL
    assert safe_batch.results[2].verdict == AuthorizationVerdict.INCONCLUSIVE_SOFT_404_OR_SHELL
    assert safe_batch.results[3].verdict == AuthorizationVerdict.INCONCLUSIVE_SOFT_404_OR_SHELL
    assert safe_batch.results[4].verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON
    assert safe_batch.results[5].verdict == AuthorizationVerdict.OUT_OF_POLICY_EVIDENCE


# ---------------------------------------------------------------------------
# 2. Non-Negative Invariant & Coverage Accounting
# ---------------------------------------------------------------------------


def test_inconclusive_axes_never_recorded_as_denied_confirmed() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/docs/{doc_id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    bob = _same_role_bob()
    alice = _owner_alice()

    cases = [
        (
            ResponseObservation(status_code=403, token_validity=TokenValidity.EXPIRED),
            AuthorizationVerdict.INCONCLUSIVE_TOKEN_EXPIRED,
        ),
        (
            ResponseObservation(status_code=401, auth_state=AuthState.AUTH_FAILED),
            AuthorizationVerdict.INCONCLUSIVE_AUTH_FAILED,
        ),
        (
            ResponseObservation(status_code=409, precondition_state=PreconditionState.UNMET),
            AuthorizationVerdict.INCONCLUSIVE_PRECONDITION_UNMET,
        ),
        (
            ResponseObservation(status_code=403, denial_reason="unknown"),
            AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON,
        ),
    ]
    reqs = [
        AuthorizationEvaluationRequest(
            operation=op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="doc-9",
            observation=obs,
            owner_identity=alice,
        )
        for obs, _ in cases
    ]
    batch = engine.evaluate_batch(reqs)
    summary = batch.coverage_summary()
    assert summary["total_evaluated"] == 4
    assert summary["denied_confirmed_count"] == 0
    assert summary["vulnerable_count"] == 0
    assert summary["inconclusive_count"] == 4
    assert [r.verdict for r in batch.results] == [exp for _, exp in cases]


# ---------------------------------------------------------------------------
# 3. Type-Preserving ID Swapper
# ---------------------------------------------------------------------------


def test_type_preserving_id_swapper_across_carriers_without_mutation() -> None:
    orig_query = {"order_id": "1001", "page": "1"}
    orig_form = {"account_id": "acct_10"}
    orig_json = {"id": 42, "nested": {"user_id": "550e8400-e29b-41d4-a716-446655440000"}}
    orig_hdrs = {"X-Tenant-Id": "tenant_1", "Accept": "application/json"}
    orig_gql = {"order_id": 77, "filter": {"id": "ord_99"}}

    snap = copy.deepcopy((orig_query, orig_form, orig_json, orig_hdrs, orig_gql))

    swapped = TypePreservingIdSwapper.swap_request(
        path="/api/v1/orders/1001",
        source_path_id="1001",
        query=orig_query,
        form=orig_form,
        json_body=orig_json,
        headers=orig_hdrs,
        graphql_variables=orig_gql,
        target_keys=("id", "order_id", "account_id", "x-tenant-id"),
        replacement=2002,
    )
    assert swapped["path"] == "/api/v1/orders/2002"
    assert swapped["query"]["order_id"] == "2002"
    assert isinstance(swapped["query"]["order_id"], str)
    assert swapped["form"]["account_id"] == "acct_2002"
    assert swapped["json_body"]["id"] == 2002
    assert isinstance(swapped["json_body"]["id"], int)
    assert swapped["headers"]["X-Tenant-Id"] == "tenant_2002"
    assert swapped["graphql_variables"]["order_id"] == 2002
    assert swapped["graphql_variables"]["filter"]["id"] == "ord_2002"

    # UUID preservation
    new_uuid = "11111111-2222-3333-4444-555555555555"
    swapped_uuid = TypePreservingIdSwapper.swap_request(
        json_body=orig_json,
        target_keys=("user_id",),
        replacement=new_uuid,
    )
    assert swapped_uuid["json_body"]["nested"]["user_id"] == new_uuid

    # Caller objects must not be mutated
    assert (orig_query, orig_form, orig_json, orig_hdrs, orig_gql) == snap


# ---------------------------------------------------------------------------
# 4. Write Safety Gating & Single-Property BOPLA Mutation Planner
# ---------------------------------------------------------------------------


def test_write_gating_and_bopla_single_property_mutations() -> None:
    read_op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    write_op = extract_operation_from_openapi_item(method="PATCH", path_template="/api/v1/orders/{id}")

    assert is_write_permitted(read_op, None) == (True, "read_only_default_eligible")
    assert is_write_permitted(write_op, None) == (False, "write_opt_in_required")
    assert is_write_permitted(write_op, WriteSafetyPolicy(allow_write=True)) == (
        False,
        "test_data_marker_required",
    )

    policy = WriteSafetyPolicy(
        allow_write=True,
        test_data_marker="test-run-marker-01",
        cleanup_contract="delete-after-run",
        request_budget=2,
    )
    assert is_write_permitted(write_op, policy, consume=False) == (True, "write_permitted")

    base = {"name": "widget", "qty": 1}
    plans = plan_bopla_mutations(
        write_op,
        base,
        {"role": "admin", "owner_id": 1, "is_verified": True},
        policy,
    )
    assert len(plans) == 2  # bounded by request_budget
    assert policy.remaining_budget == 0
    assert is_write_permitted(write_op, policy, consume=True) == (False, "write_budget_exhausted")
    assert plans[0].property_name == "role"
    assert plans[0].mutated_body == {"name": "widget", "qty": 1, "role": "admin"}
    assert plans[1].property_name == "owner_id"
    assert plans[1].mutated_body == {"name": "widget", "qty": 1, "owner_id": 1}
    assert base == {"name": "widget", "qty": 1}  # unmutated


# ---------------------------------------------------------------------------
# 5. Secret & PII Redaction
# ---------------------------------------------------------------------------


def test_secret_and_pii_redaction_across_outputs() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    alice = _owner_alice()
    bob = _same_role_bob()

    req = AuthorizationEvaluationRequest(
        operation=op,
        actor=bob,
        relationship=ActorRelationship.SAME_ROLE_OTHER,
        target_resource_id="1001",
        observation=ResponseObservation(
            status_code=200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": "sid=super_secret_cookie_val; HttpOnly",
            },
            body='{"order_id":"1001","owner":"alice@example.test","token":"tok_alice_secret_999"}',
            observed_object_ids=("1001",),
            observed_owner_markers=("alice@example.test",),
        ),
        control_observation=_control_ok('{"order_id":"1001"}', "1001"),
        owner_identity=alice,
        request_url="https://user:pass123@app.example.test/api/v1/orders/1001?api_key=tok_bob_secret_888",
    )
    res = engine.evaluate(req)
    serialized = res.to_json()
    assert "tok_alice_secret_999" not in serialized
    assert "tok_bob_secret_888" not in serialized
    assert "pass123" not in serialized
    assert "super_secret_cookie_val" not in serialized
    assert REDACTED in res.request_url
    parsed = json.loads(serialized)
    assert parsed["verdict"] == AuthorizationVerdict.VULNERABLE_BOLA.value


# ---------------------------------------------------------------------------
# 6. Strict Input Validation Edge Cases
# ---------------------------------------------------------------------------


def test_validation_rejects_malformed_inputs_cleanly() -> None:
    # bool as int
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=True)  # type: ignore[arg-type]

    # NaN / Inf in json_payload
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload={"score": math.nan})
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload={"score": math.inf})

    # Oversized int (>63-bit)
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload={"big": 10**400})

    # Circular dict
    circ: dict = {}
    circ["self"] = circ
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload=circ)

    # Excessively deep nesting
    deep: dict = {}
    cur = deep
    for _ in range(40):
        nxt: dict = {}
        cur["a"] = nxt
        cur = nxt
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload=deep)

    # None where required
    with pytest.raises(AuthorizationEngineValidationError):
        OperationDescriptor(operation_id=None, method="GET", canonical_path_template="/x")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 7. Privesc / Finding Adapter Compatibility & Deduplication
# ---------------------------------------------------------------------------


def test_privesc_finding_adapter_and_dedup() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    req = AuthorizationEvaluationRequest(
        operation=op,
        actor=_same_role_bob(),
        relationship=ActorRelationship.SAME_ROLE_OTHER,
        target_resource_id="1001",
        observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
        control_observation=_control_ok('{"order_id":"1001"}', "1001"),
        owner_identity=_owner_alice(),
        request_url="https://app.example.test/api/v1/orders/1001",
    )
    res = engine.evaluate(req)
    dkey = dedup_key_for_result(res)
    assert dkey[2] == "privesc_horizontal"

    # Duplicate results are deduplicated cleanly and construct real Finding objects
    from wscan.scanners.base import Finding

    payloads = build_finding_payloads([res, res])
    assert len(payloads) == 1
    p = payloads[0]
    assert p["check_type"] == "privesc_horizontal"
    assert p["severity"] == "high"
    assert p["cvss_score_override"] == 6.5
    assert p["evidence_type"] == AuthorizationVerdict.VULNERABLE_BOLA.value
    finding_obj = Finding(**p)
    assert finding_obj.check_type == "privesc_horizontal"
    assert finding_obj.evidence_type == AuthorizationVerdict.VULNERABLE_BOLA.value
    assert dkey[2] == "privesc_horizontal"


# ---------------------------------------------------------------------------
# 8. Regression Tests for Review Findings (4xx, Control, Substring, 3xx,
#    BOPLA Control, Composite-Key Redaction, Atomic Budget, GraphQL Comments,
#    Whole-Segment Path Swap, Strict Validation)
# ---------------------------------------------------------------------------


def test_ambiguous_4xx_statuses_are_never_denied_confirmed() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    bob = _same_role_bob()
    alice = _owner_alice()

    for code in (400, 404, 409, 429):
        res = engine.evaluate(
            AuthorizationEvaluationRequest(
                operation=op,
                actor=bob,
                relationship=ActorRelationship.SAME_ROLE_OTHER,
                target_resource_id="1001",
                observation=ResponseObservation(status_code=code),
                owner_identity=alice,
            )
        )
        assert res.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON

    # 404 with valid control AND explicit authorization_denied IS DENIED_CONFIRMED
    res_404_confirmed = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=bob,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(status_code=404, denial_reason="authorization_denied"),
            control_observation=_control_ok('{"order_id":"1001"}', "1001"),
            owner_identity=alice,
        )
    )
    assert res_404_confirmed.verdict == AuthorizationVerdict.DENIED_CONFIRMED


def test_expired_control_observation_is_rejected() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    res = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=_control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001"),
            control_observation=ResponseObservation(
                status_code=200,
                auth_state=AuthState.EXPIRED,
                body='{"order_id":"1001"}',
            ),
            owner_identity=_owner_alice(),
        )
    )
    assert not res.is_vulnerable
    assert res.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON


def test_no_substring_object_id_proof_and_no_3xx_vulnerability() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)

    # "1" inside "Request 123 queued" must NOT match as object ID proof
    res_sub = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1",
            observation=ResponseObservation(
                status_code=200,
                headers={"Content-Type": "text/plain"},
                body="Request 123 queued",
            ),
            control_observation=_control_ok('{"order_id":"1"}', "1"),
            owner_identity=_owner_alice(),
        )
    )
    assert not res_sub.is_vulnerable
    assert res_sub.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON

    # HTTP 302 redirect must NEVER become VULNERABLE_BOLA
    res_302 = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(
                status_code=302,
                headers={"Location": "/login"},
                observed_object_ids=("1001",),
            ),
            control_observation=_control_ok('{"order_id":"1001"}', "1001"),
            owner_identity=_owner_alice(),
        )
    )
    assert not res_302.is_vulnerable
    assert res_302.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON


def test_bopla_requires_valid_control_observation() -> None:
    profile_op = extract_operation_from_openapi_item(
        method="GET", path_template="/api/v1/profile/{user_id}"
    )
    matrix = AuthorizationMatrix([
        PolicyRule(
            profile_op.operation_key(),
            ExpectedDecision.ALLOW,
            role="customer",
            allowed_properties=("id", "email"),
            sensitive_properties=("internal_flags",),
        ),
    ])
    engine = AuthorizationEngine(matrix)
    res = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=profile_op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.OWNER,
            target_resource_id="user-bob",
            observation=ResponseObservation(
                status_code=200,
                json_payload={"id": "user-bob", "email": "bob@example.test", "internal_flags": True},
            ),
            control_observation=None,
            owner_identity=_same_role_bob(),
        )
    )
    assert not res.is_vulnerable
    assert res.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON


def test_secret_redaction_covers_composite_key_and_carrier_secrets() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    actor = IdentityContext(
        identity_id="user-SECRET_IN_KEY",
        role="customer",
        tenant_id="tenant-a",
        known_secrets=("SECRET_IN_KEY",),
    )
    res = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=actor,
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(
                status_code=200,
                headers={"Authorization": "Bearer CARRIER_TOK_42"},
                observed_object_ids=("1001",),
            ),
            control_observation=_control_ok('{"order_id":"1001"}', "1001"),
            owner_identity=_owner_alice(),
            request_url="https://app.example.test/api/v1/orders/1001?token=URL_SECRET_99",
        )
    )
    serialized = res.to_json()
    assert "SECRET_IN_KEY" not in serialized
    assert "CARRIER_TOK_42" not in serialized
    assert "URL_SECRET_99" not in serialized
    assert all("SECRET_IN_KEY" not in part for part in res.composite_key)


def test_atomic_write_budget_permits_exactly_once_when_budget_is_one() -> None:
    write_op = extract_operation_from_openapi_item(method="DELETE", path_template="/api/v1/orders/{id}")
    policy = WriteSafetyPolicy(
        allow_write=True,
        test_data_marker="marker-1",
        cleanup_contract="cleanup-1",
        request_budget=1,
    )
    assert is_write_permitted(write_op, policy) == (True, "write_permitted")
    assert is_write_permitted(write_op, policy) == (False, "write_budget_exhausted")
    assert is_write_permitted(write_op, policy) == (False, "write_budget_exhausted")


def test_graphql_comment_stripping_and_selected_operation() -> None:
    op = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query="# query Foo\nmutation Delete { deleteUser(id: 1) { id } }",
        variables={"id": 1},
    )
    assert op.is_graphql_mutation is True
    assert op.is_write is True
    assert op.action == "write"
    assert op.graphql_field == "deleteUser"
    assert op.operation_id == "graphql:mutation:deleteUser"


def test_graphql_block_string_and_string_literals_ignored() -> None:
    block_doc = 'mutation Delete { deleteUser(note: """query Read { x }""") { id } }'
    # "Read" only appears inside a block string, never as a real top-level operation
    with pytest.raises(AuthorizationEngineValidationError):
        extract_operation_from_graphql_observation(
            endpoint_path="/graphql",
            query=block_doc,
            operation_name="Read",
        )
    op = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query=block_doc,
    )
    assert op.is_write is True
    assert op.is_graphql_mutation is True
    assert op.graphql_field == "deleteUser"
    assert op.operation_id == "graphql:mutation:deleteUser"

    # Escaped triple quotes inside block string and single-line string ignored
    escaped_doc = (
        'query Safe { viewer(note: """hello \\""" mutation Fake { x }""", '
        'tag: "mutation Fake2 { y }") { id } }'
    )
    op_safe = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query=escaped_doc,
    )
    assert op_safe.is_write is False
    assert op_safe.is_graphql_mutation is False
    assert op_safe.graphql_field == "viewer"
    assert op_safe.operation_id == "graphql:query:viewer"


def test_graphql_multi_operation_document_selects_exact_root_field() -> None:
    multi_doc = (
        "query Read { user { id } } "
        "mutation Delete { deleteUser(id: 1) { id } }"
    )
    op_del = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query=multi_doc,
        operation_name="Delete",
    )
    assert op_del.is_write is True
    assert op_del.is_graphql_mutation is True
    assert op_del.graphql_field == "deleteUser"
    assert op_del.operation_id == "graphql:mutation:deleteUser"

    op_read = extract_operation_from_graphql_observation(
        endpoint_path="/graphql",
        query=multi_doc,
        operation_name="Read",
    )
    assert op_read.is_write is False
    assert op_read.is_graphql_mutation is False
    assert op_read.graphql_field == "user"
    assert op_read.operation_id == "graphql:query:user"

    with pytest.raises(AuthorizationEngineValidationError):
        extract_operation_from_graphql_observation(
            endpoint_path="/graphql",
            query=multi_doc,
            operation_name="Missing",
        )


def test_whole_segment_only_path_id_swapping() -> None:
    swapped = TypePreservingIdSwapper.swap_request(
        path="/v1/orders/1",
        source_path_id="1",
        replacement="2",
    )
    assert swapped["path"] == "/v1/orders/2"


def test_strict_validation_rejects_non_mapping_json_payload_and_none_parameters() -> None:
    with pytest.raises(AuthorizationEngineValidationError):
        ResponseObservation(status_code=200, json_payload=7)  # type: ignore[arg-type]

    with pytest.raises(AuthorizationEngineValidationError):
        extract_operation_from_openapi_item(
            method="GET",
            path_template="/api/v1/orders/{id}",
            parameters=None,  # type: ignore[arg-type]
        )


def test_401_and_403_require_valid_control_before_denied_confirmed() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    invalid_controls = [
        None,
        ResponseObservation(status_code=200, auth_state=AuthState.EXPIRED, body='{"id":"1"}'),
        ResponseObservation(status_code=200, token_validity=TokenValidity.EXPIRED, body='{"id":"1"}'),
        ResponseObservation(status_code=200, precondition_state=PreconditionState.UNMET, body='{"id":"1"}'),
        ResponseObservation(status_code=500, body="error"),
        ResponseObservation(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body='<html><div id="root"></div></html>',
        ),
    ]
    for status_code in (401, 403):
        for bad_ctrl in invalid_controls:
            res = engine.evaluate(
                AuthorizationEvaluationRequest(
                    operation=op,
                    actor=_same_role_bob(),
                    relationship=ActorRelationship.SAME_ROLE_OTHER,
                    target_resource_id="1001",
                    observation=ResponseObservation(
                        status_code=status_code,
                        denial_reason="authorization_denied",
                    ),
                    control_observation=bad_ctrl,
                    owner_identity=_owner_alice(),
                )
            )
            assert res.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON


def test_unknown_observation_axes_fail_closed() -> None:
    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ])
    engine = AuthorizationEngine(matrix)
    ctrl = _control_ok('{"order_id":"1001"}', "1001")

    for obs in (
        ResponseObservation(
            status_code=200,
            observed_object_ids=("1001",),
            token_validity=TokenValidity.UNKNOWN,
        ),
        ResponseObservation(
            status_code=200,
            observed_object_ids=("1001",),
            precondition_state=PreconditionState.UNKNOWN,
        ),
        ResponseObservation(
            status_code=200,
            observed_object_ids=("1001",),
            auth_state=AuthState.UNKNOWN,
        ),
    ):
        res = engine.evaluate(
            AuthorizationEvaluationRequest(
                operation=op,
                actor=_same_role_bob(),
                relationship=ActorRelationship.SAME_ROLE_OTHER,
                target_resource_id="1001",
                observation=obs,
                control_observation=ctrl,
                owner_identity=_owner_alice(),
            )
        )
        assert not res.is_vulnerable
        assert res.verdict == AuthorizationVerdict.INCONCLUSIVE_UNKNOWN_REASON


def test_finding_dedup_key_preserves_composite_identity_across_actors_and_tenants() -> None:
    from wscan.scanners.base import Finding, finding_dedup_key

    op = extract_operation_from_openapi_item(method="GET", path_template="/api/v1/orders/{id}")
    matrix = AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.CROSS_TENANT),
    ])
    engine = AuthorizationEngine(matrix)
    ctrl = _control_ok('{"order_id":"1001"}', "1001")
    obs = _control_ok('{"order_id":"1001","owner":"alice@example.test"}', "1001")

    res_bob = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=obs,
            control_observation=ctrl,
            owner_identity=_owner_alice(),
            request_url="https://app.example.test/api/v1/orders/1001",
        )
    )
    res_carol = engine.evaluate(
        AuthorizationEvaluationRequest(
            operation=op,
            actor=_cross_tenant_carol(),
            relationship=ActorRelationship.CROSS_TENANT,
            target_resource_id="1001",
            observation=obs,
            control_observation=ctrl,
            owner_identity=_owner_alice(),
            request_url="https://app.example.test/api/v1/orders/1001",
        )
    )
    payloads = build_finding_payloads([res_bob, res_carol])
    assert len(payloads) == 2
    f1 = Finding(**payloads[0])
    f2 = Finding(**payloads[1])
    k1 = finding_dedup_key(f1.check_type, f1.url, f1.field_name, f1.evidence_type)
    k2 = finding_dedup_key(f2.check_type, f2.url, f2.field_name, f2.evidence_type)
    assert k1 != k2


def test_swapper_validates_replacement_scalar_before_string_conversion() -> None:
    bad_replacements = [None, True, False, float("nan"), float("inf"), 10**400, {"a": 1}]
    for bad in bad_replacements:
        with pytest.raises(AuthorizationEngineValidationError):
            TypePreservingIdSwapper.swap_value("1", bad)
        with pytest.raises(AuthorizationEngineValidationError):
            TypePreservingIdSwapper.swap_request(
                path="/v1/orders/1",
                source_path_id="1",
                replacement=bad,
            )


@pytest.mark.parametrize("url_template", [
    "https://user:{}@app.example.test/orders",
    "https://{}@app.example.test/orders",
    "https://app.example.test/orders?token={}&token=other",
])
@pytest.mark.parametrize(("raw", "echoes"), [
    ("paper%40mint", ("paper@mint", "paper%40mint")),
    ("paper%2540mint", ("paper@mint", "paper%40mint", "paper%2540mint")),
    ("paper%2Bmint+leaf", ("paper+mint+leaf", "paper+mint leaf", "paper mint leaf")),
])
def test_url_credentials_redacted_in_conflict_diagnostics(url_template, raw, echoes):
    op = extract_operation_from_openapi_item(method="GET", path_template="/orders")
    engine = AuthorizationEngine(AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=ActorRelationship.SAME_ROLE_OTHER),
    ]))
    for echo in echoes:
        result = engine.evaluate(AuthorizationEvaluationRequest(
            operation=op,
            actor=_same_role_bob(),
            relationship=ActorRelationship.SAME_ROLE_OTHER,
            target_resource_id="1001",
            observation=ResponseObservation(status_code=409, denial_reason=echo),
            request_url=url_template.format(raw),
        ))
        assert result.diagnostics["denial_reason"] == REDACTED
        for spelling in (raw, *echoes):
            assert spelling not in result.to_json()


def test_adapter_keeps_delimiter_and_relationship_variants_distinct():
    from wscan.scanners.base import Finding, finding_dedup_key_for

    op = extract_operation_from_openapi_item(method="GET", path_template="/orders/{id}")
    relationships = (ActorRelationship.SAME_ROLE_OTHER, ActorRelationship.CROSS_TENANT)
    engine = AuthorizationEngine(AuthorizationMatrix([
        PolicyRule(op.operation_key(), ExpectedDecision.DENY, relationship=rel)
        for rel in relationships
    ]))
    request = AuthorizationEvaluationRequest(
        operation=op,
        actor=_same_role_bob(),
        relationship=relationships[0],
        target_resource_id="1001",
        observation=_control_ok('{"order_id":"1001"}', "1001"),
        control_observation=_control_ok('{"order_id":"1001"}', "1001"),
        request_url="https://app.example.test/orders/1001",
    )
    results = [
        engine.evaluate(replace(request, actor=replace(request.actor, identity_id=actor, role=role),
                                relationship=rel))
        for actor, role in [("a|b", "c"), ("a", "b|c"), ("a%7Cb", "c"),
                            ("a:,b", "c"), ("a", "b:,c")]
        for rel in relationships
    ]
    # Shift a delimiter across the operation key / operation ID boundary.
    base = results[0]
    results.extend([
        replace(base, operation_key="op|part", composite_key=("id", *base.composite_key[1:])),
        replace(base, operation_key="op", composite_key=("part|id", *base.composite_key[1:])),
    ])
    # The tenant and target ID are adjacent components as well.
    for tenant, target in [("west|1001", "detail"), ("west", "1001|detail")]:
        results.append(replace(base, composite_key=(
            *base.composite_key[:5], tenant, target, *base.composite_key[7:],
        )))
    keys = [finding_dedup_key_for(Finding(**p)) for p in build_finding_payloads(results * 2)]
    assert len(keys) == len(set(keys)) == len(results)
