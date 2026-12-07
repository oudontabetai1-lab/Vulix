# CSRF Token Expiry Detection & Safe Bounded Recovery

This document describes the deterministic state machine and bounded recovery coordinator implemented in `wscan/csrf_recovery.py`.

## Design Goals

1. **Corroborated Classification (HTTP Status Is Only a Hint)**
   Bare HTTP status codes (`403`, `419`, `422`) are never blindly classified as `csrf_stale`. Without corroborating evidence (body/JSON error code, CSRF error header, DOM signal, fresh-baseline token diff, or known rotating token lifecycle), failures classify as `unknown` with `coverage_status="inconclusive"` and `action="do_not_retry"`.
2. **No False Negatives on Unrecovered Probes**
   Probes that cannot be safely recovered are marked `untested` or `inconclusive` — never silently treated as negative/safe.
3. **Clean Boundary with `session_guard.py`**
   Authentication expiry (`401`, login redirect, login form, or session-expired signals detected via `wscan.session_guard.looks_logged_out` and `wscan.auth_detect`) returns `action="delegate_relogin"` so existing session recovery handles re-authentication instead of looping CSRF refresh.
4. **State-Changing Replay Safety**
   Mutating probes whose server-side execution state is `"unknown"` (for example, mid-flight timeout or 5xx) are blocked by default (`action="blocked_uncertain_side_effect"`, `coverage_status="inconclusive"`). Automatic replay is permitted only when `mutation_policy == MutationPolicy.ALLOW_IDEMPOTENT_REPLAY` **and** verified `IdempotencyEvidence` (`is_idempotent=True` with non-empty `idempotency_key` and `evidence_source`) is provided.
5. **Bounded Retries, Backoff, and Rate-Limit Handling**
   - Per-probe retries default to `max_retries_per_probe=1`, constrained by a thread-safe shared `RetryBudget(total_retry_budget)` (synchronized with `threading.Lock`) and exponential backoff (`backoff_seconds * 2**attempt`, capped at `max_backoff_seconds`).
   - Exhausting either limit fails closed (`action="budget_exhausted"`, `coverage_status="untested"`).
   - Rate-limited responses (`429`, `Retry-After`, or `RateLimit-Remaining: 0`) are never treated as CSRF expiry. They return `respect_rate_limit` when `Retry-After <= max_retry_after_seconds`, or `abort_rate_limited` when `Retry-After` exceeds the configured bound.
6. **Session, Actor, and Cookie-Jar Binding**
   Before reconstructing and replaying a request, `SessionTokenBinding.matches()` verifies `session_id`, `actor_id`, `cookie_jar_digest`, and optional `cookie_domain`. Any mismatch fails closed with `action="blocked_session_mismatch"`.
7. **Secret Redaction**
   Raw CSRF token values (both stale and refreshed), `Cookie`, `Set-Cookie`, `Authorization`, `Bearer`/API-key tokens, URL userinfo, and sensitive URL query parameters (such as `token`, `csrf`, `api_key`, `secret`, `auth`, `session`, `sig` in `Location`, `Referer`, or free-text URLs) are redacted from `RecoveryOutcome.reason`, `diagnostics`, `to_dict()`, and serialized JSON (`json.dumps(..., allow_nan=False)`). Only irreversible token reference IDs (`derive_token_ref_id`) are recorded.

## Failure Classification Taxonomy

| Category | Typical Corroborating Signals | Default Action | Coverage Status |
|---|---|---|---|
| `csrf_stale` | CSRF mismatch/expired body/JSON/DOM signal, `X-CSRF-Error` header, fresh-baseline token diff, or known rotating token on 403/419 | `retry_after_refresh` (if guards & budget allow) | `untested` -> `tested` on replay success |
| `csrf_missing` | Missing CSRF/XSRF header/field/cookie signal or omitted token with CSRF mention | `retry_after_refresh` (if guards & budget allow) | `untested` -> `tested` on replay success |
| `auth_expired` | HTTP 401, `session_guard.looks_logged_out`, login redirect, or session-expired body signal | `delegate_relogin` | `untested` |
| `rate_limited` | HTTP 429, `RateLimit-Remaining: 0`, or `Retry-After` with rate-limit signal | `respect_rate_limit` / `abort_rate_limited` | `untested` |
| `forbidden_policy` | RBAC/authorization/WAF denial without CSRF signal | `do_not_retry` | `inconclusive` |
| `app_validation_error` | Schema/input validation error on 400/422 without CSRF signal | `do_not_retry` | `inconclusive` |
| `unknown` | Bare 403/419/422 or conflicting/absent signals | `do_not_retry` | `inconclusive` |

## Request Reconstruction Carriers

`reconstruct_request_with_token()` returns a new immutable `ProbeRequest` without mutating the original request, preserving all non-token headers, form fields, JSON fields, and cookies:

- `header`: updates `headers[token_name]`
- `form_field`: updates `form_fields[token_name]`
- `json_field`: updates `json_body[token_name]`
- `double_submit_cookie`: updates both `cookies[cookie_token_name or token_name]` and `headers[token_name]`

## Input Validation

All numeric configuration and evidence fields (`max_retries_per_probe`, `total_retry_budget`, `backoff_seconds`, `max_backoff_seconds`, `max_retry_after_seconds`, `status_code`), request/header mappings, and recursive audit payloads enforce strict validation and raise `CsrfRecoveryValidationError` on invalid inputs (`bool`, negative values, `NaN`, `Inf`, overflowing integers, `None`/non-mapping containers, or circular references).
