# Schema Versioning and Migration Policy

This policy defines the compatibility boundary for persisted Vulix artifacts and
transport envelopes. The registry is an adapter over the canonical serializers;
it is not a replacement event store or runtime data model.

## Inventory

| schema_id | Canonical source | Owner | Readers | Lifecycle | Current/min |
|---|---|---|---|---|---|
| `vulix.checkpoint` | `wscan.checkpoint` | Scan platform | Scan/resume | Stable | 12/1 |
| `vulix.agent_state` | `wscan.agent_harness` | Agent platform | Agent/resume | Stable | 1/1 |
| `vulix.finding` | `wscan.scanners.base` | Security platform | Reports/UI/export | Stable | 1/1 |
| `vulix.probe_evidence` | `wscan.probe_ledger` | Evidence platform | Audit/report | Stable | 1/1 |
| `vulix.runtime_event` | Agent/runtime emitters | Runtime platform | Replay/audit | Stable | 1/1 |
| `vulix.artifact_manifest` | Report/artifact writers | Artifact platform | Readers/export | Stable | 1/1 |
| `vulix.api_payload` | API handlers | API platform | API clients | Stable | 1/1 |
| `vulix.ws_stream` | WebSocket handlers | Runtime platform | Dashboard clients | Stable | 1/1 |

`vulix.checkpoint` and `vulix.agent_state` versions are read from their
canonical module constants at runtime; they are not duplicated in this policy.

## Change rules

Additive fields are allowed when readers preserve unknown fields and the new
field is nullable or has a documented deterministic default. A breaking change
requires a new version, an explicit one-step migration, invariant tests, and a
rollback plan. Readers must fail closed for unsupported future versions unless a
caller explicitly requests read-only fallback. A deprecation window must cover
the oldest supported writer and all active readers.

Migrations are deterministic and idempotent. They must preserve verification
state, evidence and attempt references, redaction markers, scope and permission
metadata. Legacy completion text is explanatory metadata only; it is never
evidence that an episode executed or was confirmed.

## Runtime trace and identity

Runtime trace records are append-only. `correlation_id` identifies causal
context; `idempotency_key` identifies a replay-safe operation. Resume and replay
must deduplicate on both values and must not manufacture a second logical event.

Every artifact manifest includes a `schema_set` and `writer_version`. Workspace
identity fields are explicit and nullable: `project_id`, `inspection_id`,
`scan_id`, the execution identifier, `job_id`, and `manual_session_id`. A request that historically
assumed one active scan must provide `scan_id` when more than one active scan or
run exists.

API and WebSocket envelopes negotiate a schema version before processing. Older
compatible versions retain additive fields; unsupported or future versions return
structured diagnostics rather than silently dropping data. Stream identity is
bound to workspace and scan/run identity and must not be inferred from display
labels.

## Legacy agent mapping

| Legacy record | Versioned runtime representation |
|---|---|
| `AgentStepRecord` proposed/executed action | `ToolInvocation` and `ToolResult` |
| `RunState` status and phase | `EpisodeOutcome` |
| `RunState` hypotheses/work queue | `GoalCandidate` |
| Text completion marker | `EpisodeOutcome` metadata only, never `executed`/`confirmed` |
| Agent manifest | `vulix.artifact_manifest` with `schema_set` and writer metadata |

## File migration and rollback

File migration reads and validates the complete original byte sequence, creates a
content-addressed backup, validates all invariants, writes a temporary file in
the same directory, and atomically replaces the target. Invalid JSON, callback
errors, invariant failures, and unsupported versions leave the original file
untouched. Backups are retained for operator-controlled rollback; migration
never deletes preserved history.

## Breaking-change review checklist

- Is the change additive, or does it require a new version?
- Are unknown fields preserved and defaults deterministic?
- Are confirmation, evidence, attempt, redaction, scope, and permission markers unchanged?
- Can a replay or resume create duplicate trace events?
- Are future versions rejected or explicitly read-only?
- Are API and WebSocket negotiation diagnostics structured?
- Are migration, idempotency, rollback, and legacy fixtures covered by unit tests?
