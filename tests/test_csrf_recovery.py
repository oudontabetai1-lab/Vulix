"""Unit and regression tests for wscan.csrf_recovery."""
from __future__ import annotations

import json
import math
import threading
import pytest

from wscan.csrf_recovery import (
    CoverageStatus,
    CsrfFailureCategory,
    CsrfRecoveryCoordinator,
    CsrfRecoveryValidationError,
    IdempotencyEvidence,
    MutationPolicy,
    ProbeRequest,
    RecoveryAction,
    RefreshedToken,
    ReplayResult,
    ResponseEvidence,
    RetryBudget,
    RetryPolicyConfig,
    SessionTokenBinding,
    classify_token_failure,
    evaluate_retry_eligibility,
    reconstruct_request_with_token,
    redact_headers_for_audit,
    sanitize_audit_payload,
)
from wscan.token_lifecycle import derive_token_ref_id


def _binding(
    *,
    session_id: str = "sess-a",
    actor_id: str = "user-a",
    cookie_jar_digest: str = "jar-digest-a",
    token_source: str = "header:X-CSRF-Token",
    cookie_domain: str = "app.example.test",
) -> SessionTokenBinding:
    return SessionTokenBinding(
        session_id=session_id,
        actor_id=actor_id,
        cookie_jar_digest=cookie_jar_digest,
        token_source=token_source,
        cookie_domain=cookie_domain,
    )


def _request(
    *,
    probe_id: str = "probe-1",
    method: str = "POST",
    url: str = "https://app.example.test/api/items",
    token_carrier: str = "header",
    token_name: str = "X-CSRF-Token",
    cookie_token_name: str = "",
    is_state_changing: bool | None = None,
    server_applied_state: str = "not_applied",
    idempotency_evidence: IdempotencyEvidence | None = None,
) -> ProbeRequest:
    return ProbeRequest(
        probe_id=probe_id,
        method=method,
        url=url,
        headers={"X-Custom": "keep", "Authorization": "Bearer secret-jwt-123"},
        form_fields={"title": "hello"},
        json_body={"title": "hello", "count": 2},
        cookies={"sessionid": "raw-session-cookie-xyz"},
        token_carrier=token_carrier,
        token_name=token_name,
        cookie_token_name=cookie_token_name,
        is_state_changing=is_state_changing,
        server_applied_state=server_applied_state,
        idempotency_evidence=idempotency_evidence,
    )


# 1. Bare 403 / 419 / 422 without corroborating CSRF signal -> unknown / do_not_retry / inconclusive
@pytest.mark.parametrize("status_code", [403, 419, 422])
def test_bare_status_codes_not_misclassified_as_csrf_stale(status_code: int) -> None:
    evidence = ResponseEvidence(status_code=status_code, body="Error occurred")
    classification = classify_token_failure(evidence)
    assert classification.category == CsrfFailureCategory.UNKNOWN
    assert classification.corroborated is False
    assert classification.coverage_status == CoverageStatus.INCONCLUSIVE

    decision = evaluate_retry_eligibility(
        classification=classification,
        request=_request(),
        config=RetryPolicyConfig(),
        budget=RetryBudget(5),
    )
    assert decision.eligible is False
    assert decision.action == RecoveryAction.DO_NOT_RETRY
    assert decision.coverage_status == CoverageStatus.INCONCLUSIVE


# 2. Corroborated csrf_stale and csrf_missing via body/JSON/header/fresh-baseline diff
def test_corroborated_csrf_stale_and_missing_classification() -> None:
    stale_body = classify_token_failure(
        ResponseEvidence(status_code=403, body="CSRF token mismatch")
    )
    assert stale_body.category == CsrfFailureCategory.CSRF_STALE
    assert stale_body.corroborated is True

    stale_header = classify_token_failure(
        ResponseEvidence(status_code=403, headers={"X-CSRF-Error": "expired"})
    )
    assert stale_header.category == CsrfFailureCategory.CSRF_STALE

    stale_diff = classify_token_failure(
        ResponseEvidence(
            status_code=403,
            sent_token_ref="tok_ref_old111",
            fresh_baseline_token_ref="tok_ref_new222",
        )
    )
    assert stale_diff.category == CsrfFailureCategory.CSRF_STALE
    assert "fresh_baseline_token_diff" in stale_diff.reasons

    missing_json = classify_token_failure(
        ResponseEvidence(status_code=403, json_error_code="csrf_missing")
    )
    assert missing_json.category == CsrfFailureCategory.CSRF_MISSING
    assert missing_json.corroborated is True


# 3. auth_expired delegates cleanly to delegate_relogin
def test_auth_expired_delegates_to_relogin() -> None:
    for ev in (
        ResponseEvidence(status_code=401, body="Unauthorized"),
        ResponseEvidence(
            status_code=302,
            redirect_location="https://app.example.test/login",
            login_url="https://app.example.test/login",
        ),
        ResponseEvidence(
            status_code=200,
            final_url="https://app.example.test/login",
            login_url="https://app.example.test/login",
            body='<form><input type="email" name="email"><input type="password" name="pw"></form>',
        ),
    ):
        cls = classify_token_failure(ev)
        assert cls.category == CsrfFailureCategory.AUTH_EXPIRED
        decision = evaluate_retry_eligibility(
            classification=cls,
            request=_request(),
            config=RetryPolicyConfig(),
            budget=RetryBudget(5),
        )
        assert decision.eligible is False
        assert decision.action == RecoveryAction.DELEGATE_RELOGIN
        assert decision.coverage_status == CoverageStatus.UNTESTED


# 4. rate_limited respects bounded Retry-After and refuses exceeding max_retry_after_seconds
def test_rate_limited_respects_and_bounds_retry_after() -> None:
    cfg = RetryPolicyConfig(max_retry_after_seconds=10.0)
    within_bound = classify_token_failure(
        ResponseEvidence(status_code=429, headers={"Retry-After": "5"})
    )
    assert within_bound.category == CsrfFailureCategory.RATE_LIMITED
    assert within_bound.retry_after_seconds == 5.0
    dec_ok = evaluate_retry_eligibility(
        classification=within_bound,
        request=_request(),
        config=cfg,
        budget=RetryBudget(5),
    )
    assert dec_ok.eligible is False
    assert dec_ok.action == RecoveryAction.RESPECT_RATE_LIMIT
    assert dec_ok.wait_seconds == 5.0

    over_bound = classify_token_failure(
        ResponseEvidence(status_code=429, headers={"Retry-After": "60"})
    )
    dec_abort = evaluate_retry_eligibility(
        classification=over_bound,
        request=_request(),
        config=cfg,
        budget=RetryBudget(5),
    )
    assert dec_abort.eligible is False
    assert dec_abort.action == RecoveryAction.ABORT_RATE_LIMITED


# 5. forbidden_policy and app_validation_error are distinguished and NOT retried
def test_forbidden_policy_and_app_validation_error_not_retried() -> None:
    forbid = classify_token_failure(
        ResponseEvidence(status_code=403, body="Access denied: insufficient permissions")
    )
    assert forbid.category == CsrfFailureCategory.FORBIDDEN_POLICY

    val_err = classify_token_failure(
        ResponseEvidence(status_code=422, json_error_code="validation_error")
    )
    assert val_err.category == CsrfFailureCategory.APP_VALIDATION_ERROR

    for cls in (forbid, val_err):
        dec = evaluate_retry_eligibility(
            classification=cls,
            request=_request(),
            config=RetryPolicyConfig(),
            budget=RetryBudget(5),
        )
        assert dec.eligible is False
        assert dec.action == RecoveryAction.DO_NOT_RETRY
        assert dec.coverage_status == CoverageStatus.INCONCLUSIVE


# 6. Successful bounded refresh -> request reconstruction (header, form, JSON, double-submit) -> replay
@pytest.mark.parametrize(
    "carrier,token_name,cookie_name",
    [
        ("header", "X-CSRF-Token", ""),
        ("form_field", "csrf_token", ""),
        ("json_field", "csrfToken", ""),
        ("double_submit_cookie", "X-CSRF-Token", "csrftoken"),
    ],
)
def test_bounded_refresh_reconstructs_all_carriers_and_preserves_payload(
    carrier: str, token_name: str, cookie_name: str
) -> None:
    req = _request(
        token_carrier=carrier,
        token_name=token_name,
        cookie_token_name=cookie_name,
    )
    binding = _binding()
    seen_requests: list[ProbeRequest] = []
    sleeps: list[float] = []

    coord = CsrfRecoveryCoordinator(
        RetryPolicyConfig(max_retries_per_probe=1, backoff_seconds=0.1),
        sleep_fn=sleeps.append,
    )
    outcome = coord.recover_and_retry(
        request=req,
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=binding,
        old_token_value="old-secret-token-111",
        refresh_fn=lambda _r, b: RefreshedToken(token_value="fresh-secret-token-222", binding=b),
        replay_fn=lambda r: (seen_requests.append(r), ReplayResult(succeeded=True, status_code=200))[1],
    )
    assert outcome.recovered is True
    assert outcome.action == RecoveryAction.RECOVERED
    assert outcome.coverage_status == CoverageStatus.TESTED
    assert outcome.attempts_used == 1
    assert sleeps == [0.1]
    assert len(seen_requests) == 1
    replayed = seen_requests[0]
    assert replayed.headers["X-Custom"] == "keep"
    assert replayed.form_fields["title"] == "hello"
    assert replayed.json_body is not None and replayed.json_body["count"] == 2

    if carrier == "header":
        assert replayed.headers[token_name] == "fresh-secret-token-222"
    elif carrier == "form_field":
        assert replayed.form_fields[token_name] == "fresh-secret-token-222"
    elif carrier == "json_field":
        assert replayed.json_body[token_name] == "fresh-secret-token-222"
    elif carrier == "double_submit_cookie":
        assert replayed.cookies[cookie_name] == "fresh-secret-token-222"
        assert replayed.headers[token_name] == "fresh-secret-token-222"


# 7. Per-probe max retry (default 1) and shared total retry budget stop retries fail-closed
def test_per_probe_and_total_budget_fail_closed() -> None:
    cfg = RetryPolicyConfig(max_retries_per_probe=1, total_retry_budget=2)
    coord = CsrfRecoveryCoordinator(cfg)
    ev = ResponseEvidence(status_code=403, body="CSRF token mismatch")
    b = _binding()

    # Probe 1 first attempt consumes 1/1 per-probe and 1/2 total
    out1 = coord.recover_and_retry(
        request=_request(probe_id="p1"),
        evidence=ev,
        expected_binding=b,
        old_token_value="tok-1",
        refresh_fn=lambda _r, bind: RefreshedToken("tok-2", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=False, status_code=403),
    )
    assert out1.action == RecoveryAction.REPLAY_FAILED
    assert out1.coverage_status == CoverageStatus.INCONCLUSIVE

    # Probe 1 second attempt blocked by per-probe limit
    out1_again = coord.recover_and_retry(
        request=_request(probe_id="p1"),
        evidence=ev,
        expected_binding=b,
        old_token_value="tok-2",
        refresh_fn=lambda _r, bind: RefreshedToken("tok-3", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert out1_again.action == RecoveryAction.BUDGET_EXHAUSTED
    assert out1_again.coverage_status == CoverageStatus.UNTESTED

    # Probe 2 consumes 2/2 total
    out2 = coord.recover_and_retry(
        request=_request(probe_id="p2"),
        evidence=ev,
        expected_binding=b,
        old_token_value="tok-a",
        refresh_fn=lambda _r, bind: RefreshedToken("tok-b", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert out2.recovered is True

    # Probe 3 blocked by total budget exhaustion
    out3 = coord.recover_and_retry(
        request=_request(probe_id="p3"),
        evidence=ev,
        expected_binding=b,
        old_token_value="tok-x",
        refresh_fn=lambda _r, bind: RefreshedToken("tok-y", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert out3.action == RecoveryAction.BUDGET_EXHAUSTED
    assert out3.coverage_status == CoverageStatus.UNTESTED


# 8. State-changing probe with server_applied_state="unknown" refuses replay by default
def test_state_changing_unknown_side_effect_blocked_by_default() -> None:
    req = _request(method="POST", server_applied_state="unknown")
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    outcome = coord.recover_and_retry(
        request=req,
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        refresh_fn=lambda _r, b: RefreshedToken("tok-new", b),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert outcome.recovered is False
    assert outcome.action == RecoveryAction.BLOCKED_UNCERTAIN_SIDE_EFFECT
    assert outcome.coverage_status == CoverageStatus.INCONCLUSIVE


# 9. State-changing probe with allow_idempotent_replay + verified idempotency evidence permits replay
def test_state_changing_with_verified_idempotency_permits_replay() -> None:
    req = _request(
        method="POST",
        server_applied_state="unknown",
        idempotency_evidence=IdempotencyEvidence(
            is_idempotent=True,
            idempotency_key="idem-key-999",
            evidence_source="Idempotency-Key header",
        ),
    )
    cfg = RetryPolicyConfig(mutation_policy=MutationPolicy.ALLOW_IDEMPOTENT_REPLAY)
    coord = CsrfRecoveryCoordinator(cfg)
    outcome = coord.recover_and_retry(
        request=req,
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        old_token_value="old-tok",
        refresh_fn=lambda _r, b: RefreshedToken("new-tok", b),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert outcome.recovered is True
    assert outcome.action == RecoveryAction.RECOVERED
    assert outcome.coverage_status == CoverageStatus.TESTED


# 10. Cross-session or cross-actor token/cookie mismatch fails closed
@pytest.mark.parametrize(
    "mismatched_binding",
    [
        _binding(session_id="sess-b"),
        _binding(actor_id="user-b"),
        _binding(cookie_jar_digest="jar-digest-b"),
        _binding(cookie_domain="other.example.test"),
    ],
)
def test_cross_session_or_actor_mismatch_fails_closed(
    mismatched_binding: SessionTokenBinding,
) -> None:
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    replay_called = False

    def _replay(_r: ProbeRequest) -> ReplayResult:
        nonlocal replay_called
        replay_called = True
        return ReplayResult(succeeded=True, status_code=200)

    outcome = coord.recover_and_retry(
        request=_request(),
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        old_token_value="old-tok",
        refresh_fn=lambda _r, _b: RefreshedToken("new-tok", mismatched_binding),
        replay_fn=_replay,
    )
    assert replay_called is False
    assert outcome.recovered is False
    assert outcome.action == RecoveryAction.BLOCKED_SESSION_MISMATCH
    assert outcome.coverage_status == CoverageStatus.INCONCLUSIVE


# 11. Refresh failure or unchanged stale token stops immediately without retry loop
def test_refresh_failure_and_unchanged_token_stop_immediately() -> None:
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig(max_retries_per_probe=2))
    ev = ResponseEvidence(status_code=403, body="CSRF token mismatch")
    b = _binding()

    out_none = coord.recover_and_retry(
        request=_request(probe_id="p-none"),
        evidence=ev,
        expected_binding=b,
        refresh_fn=lambda _r, _b: None,
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert out_none.action == RecoveryAction.REFRESH_FAILED
    assert out_none.coverage_status == CoverageStatus.UNTESTED

    same_tok = "stale-token-unchanged-123"
    out_same = coord.recover_and_retry(
        request=_request(probe_id="p-same"),
        evidence=ResponseEvidence(
            status_code=403,
            body="CSRF token mismatch",
            sent_token_ref=derive_token_ref_id(same_tok),
        ),
        expected_binding=b,
        old_token_value=same_tok,
        refresh_fn=lambda _r, bind: RefreshedToken(same_tok, bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert out_same.action == RecoveryAction.TOKEN_UNCHANGED
    assert out_same.coverage_status == CoverageStatus.UNTESTED


# 12. Browser back/forward/reload stale-token scenario
def test_browser_navigation_stale_token_read_recovers_and_uncertain_mutation_blocks() -> None:
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    ev = ResponseEvidence(
        status_code=419,
        body="Page expired: CSRF token mismatch after browser back navigation",
        known_rotating_token=True,
        sent_token_ref=derive_token_ref_id("nav-old-token"),
    )
    b = _binding()

    # Safe GET/read probe recovers
    read_out = coord.recover_and_retry(
        request=_request(probe_id="nav-read", method="GET"),
        evidence=ev,
        expected_binding=b,
        old_token_value="nav-old-token",
        refresh_fn=lambda _r, bind: RefreshedToken("nav-fresh-token", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert read_out.recovered is True
    assert read_out.action == RecoveryAction.RECOVERED

    # Uncertain state-changing POST blocks safely
    mut_out = coord.recover_and_retry(
        request=_request(
            probe_id="nav-mut", method="POST", server_applied_state="unknown"
        ),
        evidence=ev,
        expected_binding=b,
        old_token_value="nav-old-token",
        refresh_fn=lambda _r, bind: RefreshedToken("nav-fresh-token", bind),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert mut_out.recovered is False
    assert mut_out.action == RecoveryAction.BLOCKED_UNCERTAIN_SIDE_EFFECT


# 13. Secret redaction & strict allow_nan=False serialization
def test_secret_redaction_and_strict_json_serialization() -> None:
    raw_old = "SUPER_SECRET_OLD_CSRF_987654"
    raw_new = "SUPER_SECRET_NEW_CSRF_123456"
    raw_cookie = "raw-session-cookie-xyz"
    raw_auth = "Bearer secret-jwt-123"

    refreshed = RefreshedToken(token_value=raw_new, binding=_binding())
    assert raw_new not in repr(refreshed)

    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    outcome = coord.recover_and_retry(
        request=_request(),
        evidence=ResponseEvidence(
            status_code=403,
            headers={
                "Set-Cookie": "sid=set-cookie-secret-999; HttpOnly",
                "X-CSRF-Error": "stale",
            },
            body="CSRF token mismatch",
        ),
        expected_binding=_binding(),
        old_token_value=raw_old,
        refresh_fn=lambda _r, _b: refreshed,
        replay_fn=lambda _r: ReplayResult(
            succeeded=True,
            status_code=200,
            headers={"Set-Cookie": "sid=replay-cookie-secret-888"},
        ),
    )
    serialized = outcome.to_json()
    parsed = json.loads(serialized)
    assert parsed["recovered"] is True
    for secret in (
        raw_old,
        raw_new,
        raw_cookie,
        raw_auth,
        "set-cookie-secret-999",
        "replay-cookie-secret-888",
    ):
        assert secret not in serialized


# 14. Strict input validation rejects bool-as-numeric, negative, NaN/Inf, overflowing ints
@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_retries_per_probe": True},
        {"max_retries_per_probe": -1},
        {"total_retry_budget": False},
        {"total_retry_budget": 10**400},
        {"backoff_seconds": True},
        {"backoff_seconds": -0.5},
        {"backoff_seconds": float("nan")},
        {"backoff_seconds": float("inf")},
        {"backoff_seconds": 10**400},
        {"max_retry_after_seconds": float("inf")},
    ],
)
def test_strict_config_validation_rejects_invalid_values(kwargs: dict) -> None:
    with pytest.raises(CsrfRecoveryValidationError):
        RetryPolicyConfig(**kwargs)


@pytest.mark.parametrize("bad_status", [False, True, 99, 600, "403"])
def test_strict_status_code_validation(bad_status: object) -> None:
    with pytest.raises(CsrfRecoveryValidationError):
        ResponseEvidence(status_code=bad_status)  # type: ignore[arg-type]


# 15. Reconstruct request does not mutate original request
def test_reconstruct_request_is_immutable() -> None:
    orig = _request(token_carrier="header", token_name="X-CSRF-Token")
    rebuilt = reconstruct_request_with_token(orig, "brand-new-token")
    assert "X-CSRF-Token" not in orig.headers
    assert rebuilt.headers["X-CSRF-Token"] == "brand-new-token"
    assert rebuilt.headers["X-Custom"] == "keep"


# 16. Regression: sanitize RecoveryOutcome.reason with stale + fresh tokens & inline auth/cookie secrets
def test_replay_failure_reason_sanitizes_fresh_token_cookies_and_auth() -> None:
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    outcome = coord.recover_and_retry(
        request=_request(),
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        old_token_value="OLDSECRET",
        refresh_fn=lambda _r, b: RefreshedToken("NEWSECRET", b),
        replay_fn=lambda _r: ReplayResult(
            succeeded=False,
            status_code=403,
            reason="failed with OLDSECRET and NEWSECRET Cookie: a=1; b=2 Authorization: Bearer XYZ sk-testkey1234 AIzaSyTestKey1234",
        ),
    )
    serialized = outcome.to_json()
    for secret in ("OLDSECRET", "NEWSECRET", "a=1", "b=2", "XYZ", "sk-testkey1234", "AIzaSyTestKey1234"):
        assert secret not in outcome.reason
        assert secret not in serialized


# 17. Regression: redact URL query secrets and userinfo in Location / Referer / free-text URLs
def test_url_query_secrets_and_userinfo_redacted_in_location_header() -> None:
    redacted = redact_headers_for_audit(
        {
            "Location": "https://user:pass@app.example/cb?token=QUERYSECRET&page=1",
            "Referer": "https://app.example/form?csrf_token=CSRFQUERY&ok=true",
        }
    )
    assert "QUERYSECRET" not in redacted["Location"]
    assert "user:pass" not in redacted["Location"]
    assert "page=1" in redacted["Location"]
    assert "CSRFQUERY" not in redacted["Referer"]
    assert "ok=true" in redacted["Referer"]


# 18. Regression: RetryBudget.consume is atomic under concurrent threads
def test_retry_budget_consume_atomic_under_concurrency() -> None:
    budget = RetryBudget(total_retry_budget=1)
    num_threads = 8
    barrier = threading.Barrier(num_threads)
    results: list[bool] = []
    lock = threading.Lock()

    def _worker() -> None:
        barrier.wait()
        ok, _ = budget.consume("probe-concurrent", max_retries_per_probe=1)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=_worker) for _ in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(1 for r in results if r) == 1
    assert budget.consumed == 1
    assert budget.probe_attempts("probe-concurrent") == 1


# 19. Regression: None/malformed mappings and circular structures raise CsrfRecoveryValidationError
def test_malformed_mappings_and_circular_structures_raise_validation_error() -> None:
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    with pytest.raises(CsrfRecoveryValidationError):
        coord.recover_and_retry(
            request=None,  # type: ignore[arg-type]
            evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
            expected_binding=_binding(),
            refresh_fn=lambda _r, b: RefreshedToken("tok", b),
            replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
        )

    with pytest.raises(CsrfRecoveryValidationError):
        ProbeRequest(
            probe_id="p-bad",
            method="POST",
            url="https://app.example.test/api",
            headers=None,  # type: ignore[arg-type]
        )

    with pytest.raises(CsrfRecoveryValidationError):
        ProbeRequest(
            probe_id="p-bad-list",
            method="POST",
            url="https://app.example.test/api",
            headers=[],  # type: ignore[arg-type]
        )

    circular_dict: dict = {}
    circular_dict["self"] = circular_dict
    with pytest.raises(CsrfRecoveryValidationError):
        sanitize_audit_payload(circular_dict)

    circular_list: list = []
    circular_list.append(circular_list)
    with pytest.raises(CsrfRecoveryValidationError):
        sanitize_audit_payload(circular_list)


# 20. Regression: request carrier CSRF token redacted even when old_token_value is omitted
def test_carrier_csrf_token_redacted_without_old_token_value() -> None:
    req = ProbeRequest(
        probe_id="probe-carrier-secret",
        method="POST",
        url="https://app.example.test/api/items",
        headers={"X-CSRF-Token": "OLDSECRET", "X-Debug": "echo OLDSECRET"},
    )
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    outcome = coord.recover_and_retry(
        request=req,
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        refresh_fn=lambda _r, b: RefreshedToken("NEWSECRET", b),
        replay_fn=lambda _r: ReplayResult(
            succeeded=False, status_code=403, reason="rejected OLDSECRET"
        ),
    )
    serialized = outcome.to_json()
    assert "OLDSECRET" not in outcome.reason
    assert "OLDSECRET" not in str(outcome.diagnostics)
    assert "OLDSECRET" not in serialized


# 21. Regression: probe_id containing or equalling fresh/stale token is redacted
def test_probe_id_matching_secret_token_is_redacted() -> None:
    req = _request(probe_id="NEWSECRET")
    coord = CsrfRecoveryCoordinator(RetryPolicyConfig())
    outcome = coord.recover_and_retry(
        request=req,
        evidence=ResponseEvidence(status_code=403, body="CSRF token mismatch"),
        expected_binding=_binding(),
        old_token_value="OLDSECRET",
        refresh_fn=lambda _r, b: RefreshedToken("NEWSECRET", b),
        replay_fn=lambda _r: ReplayResult(succeeded=True, status_code=200),
    )
    assert "NEWSECRET" not in outcome.probe_id
    assert "NEWSECRET" not in str(outcome.to_dict())
    assert "NEWSECRET" not in outcome.to_json()


# 22. Regression: reconstruct_request_with_token(None, "new") raises CsrfRecoveryValidationError
def test_reconstruct_request_with_none_raises_validation_error() -> None:
    with pytest.raises(CsrfRecoveryValidationError):
        reconstruct_request_with_token(None, "new")  # type: ignore[arg-type]
