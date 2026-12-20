# Architecture Decision Record: Exploration-Only Profile & LLM Permission Boundary

## Status

Accepted (Canonical Permission Boundary & Fail-Closed Enforcement)

## Context

Vulix operates three established scan modes — **Normal** (deterministic scanners), **Agent** (autonomous browser assessment), and **Hybrid** (Agent recon followed by deterministic Normal scanning). Introducing low-impact autonomous exploration (**Exploration-only**) and local-evidence-only copilot guidance (**Advisor**) requires a single canonical permission boundary so that:

1. LLM autonomous execution in Exploration-only is strictly bounded to approved, low-impact, read-only exploration and observation.
2. Active vulnerability scanning stays cleanly separated in existing deterministic scanners and explicit human-initiated inspection — without creating new Scanner classes or new scan Phases.
3. Advisor is structurally restricted to local evidence reading and advisory only, with zero network egress, zero browser launching, and zero arbitrary tool/command execution.
4. Scope, operation safety, and step/request budgets are enforced deterministically at the engine boundary, fail-closed when unconfigured, unknown, or failing, and cannot be widened by LLM outputs or proposals.

## Decision

Establish `wscan/permission_boundary.py` as the single canonical source of truth for execution profile permissions (`ExecutionProfile`, `PERMISSION_MATRIX`, `PermissionBoundary`, `BoundaryBudget`, `DenialReason`, `LocalEvidenceAdvisor`), reusing existing subsystems rather than duplicating them.

### 1. Audit & Reuse / Gap / Migration Mapping

| Existing Component | Classification | Role in Permission Boundary |
|---|---|---|
| `wscan/agent_harness.py` (`AgentHarness`, `AgentWorkItem`, `ToolInvocation`, `ToolResult`, `RuntimeProfile`) | **Reuse** | Retains step budget accounting, WorkItem lifecycle, redacted audit trails, and Agent feature presets (`minimal`/`standard`/`experimental`). |
| `wscan/runtime_scope_guard.py` (`ScopePolicy`, `runtime_scope_decision` -> `RuntimeScopeSentinel`) | **Reuse** | Provides fail-closed destination scope validation (`target_urls`, `access_urls`, `exclude_urls`) invoked directly by `PermissionBoundary`. |
| `wscan/state_profile.py` (`is_state_changing`, `looks_destructive`) | **Reuse** | Provides deterministic HTTP method and destructive action/URL classification. |
| `wscan/agent_scanner_tools.py` (`AgentScannerTools`) | **Migrate / Wire** | Enforces `PermissionBoundary` before tool registration (`register_controller_actions`) and execution (`schedule_scanner`, `run_scanner_work`, `verify_hypothesis`, `dispatch_tool`). |
| `wscan/agent_grounding_tools.py` (`GroundingDispatcher`) | **Migrate / Wire** | Filters controller registration via `allowed_tools` so `exploration_only` exposes only passive observation tools (`analyze_js_dataflow`, `fingerprint_tech`). |
| `wscan/llm_agent_browser.py` (`AgentBrowserScanner`, `filter_probe_actions`, `_agent_network_block_reason`) | **Migrate / Wire** | Enforces `PermissionBoundary` at launch, action filtering, and CDP Fetch network interception. |
| `wscan/capability_manifest.py` & `wscan/ui_registry.py` | **Reuse** | Remain read-only static capability declarations; `/api/permission-boundary` exposes the canonical runtime boundary matrix and denial reasons. |
| `wscan/permission_boundary.py` | **New (Gap)** | Canonical permission matrix, fail-closed evaluator, immutable budget, canonical denial reasons, and zero-network `LocalEvidenceAdvisor`. |

### 2. Canonical Permission Matrix

| Profile | Observation | Approved Read-Only Navigation | State-Changing / Unknown Ops | LLM Active Scanner | Human Active Scanner | Advisor (Local Evidence) | Arbitrary Request / Command | Feature Flag Required |
|---|---|---|---|---|---|---|---|---|
| `normal` | Allow | Allow | Policy-gated (`state_profile`) | Deny | Allow | Allow | Deny | No |
| `agent` | Allow | Allow | Scope/guard-gated | Allow | Allow | Allow | Deny | No |
| `hybrid` | Allow | Allow | Scope/guard-gated | Allow | Allow | Allow | Deny | No |
| `exploration_only` | Allow | Allow (`GET`/`HEAD`/`OPTIONS` in-scope only) | **Deny (fail-closed)** | **Deny** | Allow (separated) | Allow | **Deny** | Yes (`features.exploration_only_profile`) |
| `advisor` | Allow (local only) | **Deny (`network_forbidden`)** | **Deny** | **Deny** | Allow (separated) | Allow | **Deny** | Yes (`features.exploration_only_profile`) |

#### Tool & Action Boundaries

- **`exploration_only`**:
  - Allowed grounding tools: `analyze_js_dataflow`, `fingerprint_tech` (passive static/fingerprint analysis only; `confirm_injection` and `get_bypass_variants` are omitted and blocked).
  - Allowed scanner tools: `list_scanner_capabilities` (read-only metadata only; `schedule_scanner`, `run_scanner_work`, `verify_hypothesis` are omitted and blocked with `active_scanner_forbidden`).
  - Allowed HTTP methods: `GET`, `HEAD`, `OPTIONS` only, with no request body and no destructive target patterns. Known state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) return `state_changing_operation`; unknown or empty methods return `unknown_operation_safety`.
  - An existing browser `storage_state` may be reused for authenticated read-only observation. LLM-controlled login bootstrap using username, password, or TOTP is rejected before browser/network startup with `auth_bootstrap_forbidden`; the model does not submit authentication forms in this profile.
  - Mutating or unknown-mutability browser actions (`input_text`, `upload_file`, `click_element`, etc.) are denied at `filter_probe_actions`.
- **`advisor`**:
  - Implemented by `LocalEvidenceAdvisor`, which holds no HTTP client, browser session, scanner engine, or subprocess runner.
  - Any network request, browser launch, navigation, active scanner invocation, or arbitrary command returns `network_forbidden` / `active_scanner_forbidden` / `arbitrary_command_forbidden`.

### 3. Fail-Closed Invariants & Non-Escalation

- **Fail-closed on unset/invalid state**: Empty or unknown profile (`unconfigured_profile` / `invalid_profile`), unconfigured scope (`unconfigured_scope`), disabled feature flag (`feature_disabled`), unknown HTTP method or unverified operation safety (`unknown_operation_safety`), invalid/exhausted budget (`budget_exhausted`), and internal evaluation errors (`boundary_error`) always deny.
- **No silent downgrade**: Requesting `exploration_only` or `advisor` while `features.exploration_only_profile` is disabled fails closed with `feature_disabled` instead of falling back to `agent`.
- **Immutable boundary against LLM proposals**: `PermissionBoundary` and `BoundaryBudget` cannot be mutated by LLM outputs or tool arguments. Any attempt to pass escalation actions or nested keys (`expand_scope`, `override_policy`, `set_profile`, `allow_active_scanner`, `increase_budget`, `disable_guard`, etc.) is rejected with `permission_escalation_forbidden`.

### 4. UI / API / CLI / Config Consistency

- **Config**: `config/wscan.yaml` defines `features.exploration_only_profile: false` (opt-in, read via `dict.get("exploration_only_profile", False)` for full backward compatibility).
- **Dashboard UI**: `templates/dashboard.html` exposes the `探索専用/Advisor 権限境界` toggle (`tog-exploration_only_profile`) synced with `/api/config/defaults`.
- **API**: `GET /api/permission-boundary` (and `/api/v1/permission-boundary`) returns the canonical `profiles` matrix, `denial_reasons` map, `feature_flag`, and current `feature_enabled` state.
- **CLI**: `python main.py agent https://example.com --execution-profile exploration_only --exploration-only-profile` (`--execution-profile` accepts `agent`, `exploration_only`, or `advisor`) validates profile names upfront (exit code 2 on unknown values) and enforces the same `PermissionBoundary` launch and runtime checks.

### 5. Feature Flag, Migration, and Regression Policy

- **Feature Flag Rollout**: `features.exploration_only_profile` defaults to `false`. Existing Normal, Agent, and Hybrid workflows are unaffected while the flag is off or on.
- **Migration**:
  1. Phase 1 (this ADR): Canonical `PermissionBoundary`, opt-in feature flag, engine/tool/CDP boundary enforcement, `/api/permission-boundary`, CLI/dashboard wiring, and synthetic boundary tests.
  2. Phase 2 (implemented): Dedicated Exploration-only / Advisor workflows in the `/app` UI consuming `/api/permission-boundary` and `/api/v1/workspace/*` directly without duplicating permission logic in frontend code (see [Exploration-only, Advisor & Common Workspace Guide](exploration-and-advisor-guide_ja.md)).
- **Regression Policy**:
  - `tests/test_permission_boundary.py` is registered in `tests/ci_required_allowlist.txt` and runs in required CI checks.
  - Every new tool or action exposed to an LLM must be classified in `wscan/permission_boundary.py` and accompanied by both an allowed safe-twin test and an explicit denial test for `exploration_only` and `advisor`.
  - Human-initiated inspection compatibility (`actor="human"` and existing Normal/Agent/Hybrid suites) must remain green.
