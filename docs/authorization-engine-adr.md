# Architecture Decision Record: Independent Authorization Engine

## Status

Accepted (Phase 1: Pure deterministic foundation, typed contracts, and adapter helpers)

## Context

Access-control defects — Broken Object Level Authorization (BOLA / IDOR), Broken Function Level Authorization (BFLA / vertical privilege escalation), Broken Object Property Level Authorization (BOPLA / excessive data exposure and mass assignment), unauthenticated access, and forced browsing — cannot be reliably evaluated by ad-hoc URL regex heuristics or HTTP status/length comparisons alone.

Existing privilege-escalation scanning (`wscan/scanners/privesc.py`) couples HTTP transport, URL-name heuristics (`PROTECTED_PATH_RE`), and inline response comparison. This creates three structural gaps:

1. **False negatives on normal API paths**: Filtering by privileged-looking path segments (such as `admin`) skips standard object-level API routes like `/api/v1/orders/{order_id}` or GraphQL resolvers.
2. **False positives on HTTP 200 shells**: Comparing only status codes or response lengths misclassifies login pages, SPA fallback shells, and soft-404 responses as authorized resource access.
3. **False negatives in coverage reporting**: Treating CSRF token expiry, authentication expiry, unmet workflow preconditions, or unknown denial reasons as clean authorization denials hides untested surfaces.

## Decision

Introduce a standalone, pure-Python, zero-network `AuthorizationEngine` service in `wscan/authorization_engine.py` that acts as the single deterministic evaluation contract shared across Normal, Agent, Hybrid, and manual differential workflows.

### 1. Service Boundaries & Dependency Direction

- `wscan/authorization_engine.py` is a pure domain service with **no** network I/O, **no** browser dependency, and **no** dependency on `ScanEngine` or `BaseScanner`.
- Dependency direction (target state, **not yet implemented**): scanners (`wscan/scanners/privesc.py`, `wscan/scanners/mass_assignment.py`, and future GraphQL/API authorization adapters) will depend **on** `AuthorizationEngine` by submitting typed `AuthorizationEvaluationRequest` objects and consuming `AuthorizationEvaluationResult` records. In Phase 1 no scanner, `ScanEngine`, or CLI path imports this module.
- This prevents creating a competing parallel scanner engine while unifying verdict semantics, evidence requirements, coverage accounting, and redaction.

### 2. Integration Interfaces

| Subsystem | Integration Contract |
|---|---|
| **Identity / Role Registry** | Supplies `IdentityContext` (`identity_id`, `role`, `tenant_id`, `owner_markers`, `known_secrets`). `owner_markers` (e.g. account handles, org IDs) are kept strictly separate from `known_secrets` (tokens, cookies, PII) so evidence matching never leaks credentials. |
| **Expected Policy Matrix** | `AuthorizationMatrix` maps `(operation_key, identity/role/unauth, ActorRelationship)` to `ExpectedDecision` (`ALLOW`, `DENY`, `UNKNOWN`). `UNKNOWN` policy never fabricates a vulnerable finding from ungrounded privilege guesses. |
| **State / Workflow Precondition** | `ResponseObservation.precondition_state` (`MET`, `UNMET`, `UNKNOWN`) separates workflow-state rejections from authorization denials. |
| **Token Lifecycle / CSRF Recovery** | `ResponseObservation.token_validity` (`VALID`, `EXPIRED`, `MISSING`, `UNKNOWN`) is the axis through which `wscan/csrf_recovery.py` signals are intended to flow (wiring is future work, not implemented in Phase 1) so expired CSRF/anti-forgery tokens are never misclassified as authorization denials. |
| **Common Transport / Discovery** | Deterministic operation extractors normalize OpenAPI/Postman items, HTTP crawl/HAR observations, forced-browsing candidates, and GraphQL operations (without requiring introspection) into `OperationDescriptor`. GraphQL extraction tokenizes documents while skipping comments, single-line strings, and `"""..."""` block strings, parses only top-level operation definitions, extracts `graphql_field`/`operation_id` strictly from the selected operation's own selection set, raises `AuthorizationEngineValidationError` if a requested `operation_name` is absent, and conservatively marks multi-operation documents with an omitted `operation_name` as `is_write=True` if any top-level `mutation` is present. |
| **Finding / Coverage Evidence** | Adapter helpers (`build_finding_payloads`, `dedup_key_for_result`) emit `Finding`-compatible payloads and deduplication keys aligned with `wscan/scanners/base.py` and `wscan/scanners/privesc.py`, plus `coverage_summary()` aligned with fail-closed coverage accounting. |

### 3. Stable Composite Key

Every evaluation is keyed by a deterministic composite tuple:

```text
(operation_id, method, canonical_path_template, identity_id, role, tenant_id, resource_id, action, workflow_state, relationship)
```

- Operations are **never** filtered out by privileged-looking URL regexes (such as `admin`).
- Evaluations are **never** deduplicated by URL-only `seen` sets; the same path template evaluated under different methods, identities, roles, tenants, resource IDs, actions, workflow states, or relationships remains distinct.
- Displayed key components are redacted. When a component contains a known secret, the result also carries a non-reversible keyed digest (process-local HMAC) of the raw component, and the Finding dedup key includes it, so distinct secret-bearing identities never collapse into one finding while the raw value is never emitted.

### 4. Independent Observation Axes & Explicit Verdicts

`AuthorizationEngine` evaluates six independent axes:

1. `expected_policy` (`ALLOW`, `DENY`, `UNKNOWN`)
2. `auth_state` (`AUTHENTICATED`, `UNAUTHENTICATED`, `AUTH_FAILED`, `EXPIRED`, `UNKNOWN`)
3. `token_validity` (`VALID`, `EXPIRED`, `MISSING`, `UNKNOWN`)
4. `precondition_state` (`MET`, `UNMET`, `UNKNOWN`)
5. `reachability_state` (`REACHABLE`, `SOFT_404_OR_SHELL`, `UNREACHABLE`, `UNKNOWN`)
6. `execution_outcome` (`ALLOWED`, `DENIED`, `ERROR`, `UNKNOWN`)

These resolve into an explicit `AuthorizationVerdict`:

- **Confirmed Vulnerabilities**:
  - `VULNERABLE_BOLA` — Horizontal or cross-tenant object-level unauthorized access with control baseline and concrete object/owner/state proof.
  - `VULNERABLE_BFLA` — Vertical function-level unauthorized execution by a lower-privilege identity confirmed against control baseline and policy.
  - `VULNERABLE_BOPLA` — Excessive property exposure (schema/property diff against authorized baseline) or confirmed unauthorized property mutation.
  - `VULNERABLE_UNAUTH` — Unauthenticated access to a protected operation confirmed against an authorized control baseline and concrete evidence.
  - `VULNERABLE_FORCED_BROWSING` — Discovered non-public resource confirmed accessible outside policy after passing the soft-404 / SPA-shell / login-page filter and control baseline check.
- **Confirmed Negative**:
  - `DENIED_CONFIRMED` — Explicit authorization denial with valid authentication, valid CSRF/anti-forgery token, met workflow precondition, and known denial reason.
- **Inconclusive / Untested (Non-Negative Invariant)**:
  - `INCONCLUSIVE_TOKEN_EXPIRED`
  - `INCONCLUSIVE_PRECONDITION_UNMET`
  - `INCONCLUSIVE_AUTH_FAILED`
  - `INCONCLUSIVE_SOFT_404_OR_SHELL`
  - `INCONCLUSIVE_UNKNOWN_REASON`
  - `OUT_OF_POLICY_EVIDENCE` (policy is `UNKNOWN`, or expected `ALLOW` is satisfied without excessive properties). A missing or invalid control baseline yields `INCONCLUSIVE_UNKNOWN_REASON`, not `OUT_OF_POLICY_EVIDENCE`.

### 5. Non-Negative & Fail-Closed Axis Invariants

- Token expiry, authentication failure, unmet workflow preconditions, soft-404 / SPA-shell / login-page HTTP 200 responses, HTTP `3xx` redirects, ambiguous HTTP `4xx`/`5xx` statuses (`400`, `409`, `429`, or `404` without explicit authorization-denial semantics), or unknown rejection reasons **must never** be recorded as `DENIED_CONFIRMED` and **must never** be promoted to a vulnerable verdict.
- **Control Baseline Required for Confirmed Negatives**: `DENIED_CONFIRMED` on HTTP `401`, `403`, or `404` requires a valid passing `control_observation` (`200 <= status_code < 300`, `AuthState.AUTHENTICATED`, `TokenValidity.VALID`, `PreconditionState.MET`, non-shell). Missing or invalid controls always yield `INCONCLUSIVE_UNKNOWN_REASON`.
- **Fail-Closed on `UNKNOWN` Axes**: `TokenValidity.UNKNOWN`, `PreconditionState.UNKNOWN`, or `AuthState.UNKNOWN` always fail closed to `INCONCLUSIVE_UNKNOWN_REASON` (never `VULNERABLE_*` or `DENIED_CONFIRMED`). Omitted `ResponseObservation` axes default to `UNKNOWN`; callers must state authenticated/valid/met explicitly.
- **Fail-Closed on Contradictory Axes**: `AUTH_FAILED` / `EXPIRED` yield `INCONCLUSIVE_AUTH_FAILED` for every relationship. `relationship == UNAUTH` requires `AuthState.UNAUTHENTICATED` and an actor with `is_authenticated=False`; every other relationship requires `AuthState.AUTHENTICATED` and an authenticated actor. Any mismatch yields `INCONCLUSIVE_UNKNOWN_REASON`.
- Batch evaluation (`evaluate_batch`) evaluates **all** submitted candidates without stopping at the first finding, returning every confirmed finding alongside every inconclusive coverage record.

### 6. Write Safety Contract

- Read-only operations (`GET`, `HEAD`, and non-mutation GraphQL `query` operations) are default-eligible for differential authorization checks.
- Write/mutating operations (`POST`, `PUT`, `PATCH`, `DELETE`, or GraphQL `mutation` operations) are **blocked by default** unless an explicit `WriteSafetyPolicy` grants:
  - `allow_write=True`
  - A non-empty `test_data_marker` identifying dedicated test data
  - A non-empty `cleanup_contract` describing rollback/cleanup responsibility
  - An atomically consumable, thread-safe `request_budget` (`WriteSafetyPolicy.consume_budget()` / `is_write_permitted(..., consume=True)`). Once exhausted, subsequent writes fail closed with `write_budget_exhausted`.
- Property-level write mutation planning (`plan_bopla_mutations`) generates single-property mutation candidates (one `readonly`/`owner`/`admin` field mutated at a time) strictly gated by and consuming from `WriteSafetyPolicy`, designed to integrate with `wscan/scanners/mass_assignment.py`.

### 7. Evidence, Adapter & Redaction Invariants

- Vulnerability confirmation (`VULNERABLE_BOLA`, `VULNERABLE_BFLA`, `VULNERABLE_BOPLA`, `VULNERABLE_UNAUTH`, `VULNERABLE_FORCED_BROWSING`) requires:
  1. Clean HTTP `2xx` (never `3xx` redirects or soft-404/SPA/login shells),
  2. A valid authorized control/baseline observation (`200 <= status_code < 300`, `AuthState.AUTHENTICATED`, `TokenValidity.VALID`, `PreconditionState.MET`, and non-shell), and
  3. Concrete structured resource evidence (exact object ID match in `observed_object_ids` or `json_payload`, owner marker match, sensitive/excessive schema property diff, GraphQL field data, or confirmed state delta) — never raw substring containment, HTTP status code, or content-length similarity alone.
- `build_finding_payloads` emits exact `wscan.scanners.base.Finding(**payload)` keyword dictionaries (`check_type`, `severity`, `url`, `field_name`, `payload`, `evidence`, `confidence`, `evidence_type`, `evidence_details`, `cvss_score_override`, `cvss_vector_override`), encoding the redacted composite key into `field_name` so `wscan.scanners.base.finding_dedup_key` preserves full composite identity across distinct actors, tenants, roles, resources, and workflow states.
- All serialized outputs — including `composite_key`, `operation_key`, `request_url`, `reason`, `evidence`, `diagnostics`, `to_dict()`, and `to_json(allow_nan=False)` — redact full-line credential headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-CSRF-Token`, `X-XSRF-Token`), carrier-derived header/URL secrets, URL userinfo, query parameters, and fragment (raw and decoded spellings), and caller-declared `known_secrets` / PII values without mutating caller inputs.
- Input dataclasses exclude secret-bearing fields (`known_secrets`, observation headers/bodies, request URL, object identifiers) from `repr`, and validation errors never echo raw input keys or string values.
- Resource limits: URL length 8,192, at most 4 URL decode rounds (deeper encodings are rejected as input errors), `redact_text` input 65,536 characters (longer input is fully redacted), GraphQL documents 100,000 characters / 20,000 tokens. Unterminated GraphQL strings, unclosed or missing selection sets, and documents without any operation are input errors.

## Migration Path

- **Phase 1 (Current)**: Pure deterministic `AuthorizationEngine`, typed models, operation extractors, type-preserving ID swapper, soft-404/SPA/login classifier, BOPLA property diff & gated write mutation planner, redaction, coverage summary, and non-breaking `privesc`/Finding adapter helpers. Existing `wscan/scanners/privesc.py` behavior and tests remain untouched.
- **Phase 2 (Follow-up)**: Wire live HTTP/GraphQL transport adapters in `wscan/scanners/privesc.py` and `wscan/scanners/mass_assignment.py` to submit `AuthorizationEvaluationRequest`s to `AuthorizationEngine`, replacing ad-hoc URL regex filtering and inline status/length heuristics while preserving Finding compatibility.
